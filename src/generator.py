"""
File: Test Case Generation

Copyright (C) Microsoft Corporation
SPDX-License-Identifier: MIT
"""
from __future__ import annotations

import random
import abc
import re
import shutil
from typing import List, Tuple, Optional
from subprocess import CalledProcessError, run
from copy import deepcopy

from .isa_loader import InstructionSet
from .interfaces import Generator, TestCase, Operand, RegisterOperand, FlagsOperand, \
    MemoryOperand, ImmediateOperand, AgenOperand, LabelOperand, OT, Instruction, BasicBlock, DispatchTable, \
    Function, OperandSpec, InstructionSpec, CondOperand, Actor, ActorMode, ActorPL, \
    NotSupportedException
from .util import Logger
from .config import CONF
from .helpers import build_test_case, parse_testcase, parse_single_input, build_indirect_dispatch_table, add_simple_phr_reset



# ==================================================================================================
# Generator Interface
# ==================================================================================================
class Pass(abc.ABC):

    def __init__(self) -> None:
        self.LOG = Logger()
        super().__init__()

    @abc.abstractmethod
    def run_on_test_case(self, test_case: TestCase) -> None:
        pass


class Printer(abc.ABC):
    prologue_template: List[str]
    epilogue_template: List[str]

    @abc.abstractmethod
    def print(self, test_case: TestCase, outfile: str) -> None:
        pass


class ConfigurableGenerator(Generator, abc.ABC):
    """
    The interface description for Generator classes.
    """
    instruction_set: InstructionSet
    test_case: TestCase
    parsed_template: Optional[TestCase] = None
    passes: List[Pass]  # set by subclasses
    printer: Printer  # set by subclasses

    LOG: Logger  # name capitalized to make logging easily distinguishable from the main logic

    def __init__(self, instruction_set: InstructionSet, seed: int):
        super().__init__(instruction_set, seed)
        self.LOG = Logger()
        self.LOG.dbg_gen_instructions(instruction_set.instructions)
        # NOTE: self.instruction_set is the instructions after all the filtering
        self.control_flow_instructions = \
            [i for i in self.instruction_set.instructions if i.control_flow]
        assert self.control_flow_instructions or CONF.max_successors_per_bb <= 1, \
               "The instruction set is insufficient to generate a test case"

        self.non_control_flow_instructions = \
            [i for i in self.instruction_set.instructions if not i.control_flow]
        assert self.non_control_flow_instructions, \
            "The instruction set is insufficient to generate a test case"

        self.non_memory_access_instructions = \
            [i for i in self.non_control_flow_instructions if not i.has_mem_operand]
        if CONF.avg_mem_accesses != 0:
            memory_access_instructions = \
                [i for i in self.non_control_flow_instructions if i.has_mem_operand]
            self.load_instruction = [i for i in memory_access_instructions if not i.has_write]
            self.store_instructions = [i for i in memory_access_instructions if i.has_write]
            # TODO: make ISA-INDEPENDENT 
            # NOTE: for now, support only direct calls
            self.call_instructions = [i for i in self.control_flow_instructions if i.name == "call" and i.operands[0].type == OT.LABEL]
            assert self.load_instruction or self.store_instructions, \
                "The instruction set does not have memory accesses while `avg_mem_accesses > 0`"
        else:
            self.load_instruction = []
            self.store_instructions = []

    def set_seed(self, seed: int) -> None:
        self._state = seed

    def update_seed(self) -> None:
        if self._state == 0:
            self._state = random.randint(1, 1000000)
            self.LOG.inform("prog_gen",
                            f"Setting program_generator_seed to random value: {self._state}")
        random.seed(self._state)
        self._state += 1

    def create_test_case(self, asm_file: str, disable_assembler: bool = False) -> TestCase:
        self.test_case = TestCase(self._state)
        if not asm_file:
            asm_file = 'generated.asm'

        # set seeds
        self.update_seed()

        # create actors
        if len(CONF._actors) != 1:
            self.LOG.error("Generation of test cases with multiple actors is not yet supported")
        
        self.create_actors(self.test_case)

        # create the main function - #NOTE: number of functions defined where?
        default_actor = self.test_case.actors["main"]
        
        min_functions = CONF.min_function_per_actor if CONF.min_function_per_actor >=1 else 1
        max_functions = CONF.max_function_per_actor if min_functions <= CONF.max_function_per_actor else min_functions

        assert min_functions <= max_functions, "min_functions > max_functions"
        assert min_functions >= 0, "min_functions < 0"


        functions_count = random.randint(min_functions, max_functions)

        # maybe use here a placeholder for the first function (so it would be always the main one)
        #func = self.generate_function(".function_0", default_actor, self.test_case)
        
        # build in reversed order (so could allow jump from func_i to func_j when i<j)
        for i in reversed(range(functions_count)):
            func = self.generate_function(f".function_{i}", default_actor, self.test_case)
            self.add_terminators_in_function(func)
            self.add_instructions_in_function(func) 

            self.test_case.functions.append(func)

        # add Secuirty Premitives
        # security_premitives = self.get_security_premitives_instructions()
        # if security_premitives:
        #     instruction_to_add = random.choice(security_premitives)
        #     function_to_add_to = random.choice(self.test_case.functions)
        #     chosen_bb = random.choice(function_to_add_to)

        #     chosen_bb.insert_somewhere(instruction_to_add)

        # rotate order of functions (so func_0 would be the first)
        self.test_case.functions = self.test_case.functions[::-1]

        #build dispatch_table_offsets
        self.test_case.update_dispatch_tables()

        # process the test case
        for p in self.passes:
            p.run_on_test_case(self.test_case)


        # add symbols to test case

        self.add_required_symbols(self.test_case)
        self.printer.print(self.test_case, asm_file)
        self.test_case.asm_path = asm_file

        if not CONF.disable_indirect_dispatch_table:
            build_indirect_dispatch_table(self.test_case, asm_file)
        if not CONF.disable_phr_reset:
            add_simple_phr_reset(self.test_case, asm_file)

        self.test_case = self.asm_parser.parse_file(asm_file)
        
        # if need to enforce CBP seperation, add padding before each BB to make sure all
        # branches have PC[5]=0
        if CONF.enforce_cbp_seperation:

            # Get code base from KM
            with open("/sys/x86_executor/print_code_base", "r") as cb:
                code_base_address = int(cb.read(), 16) + 0x27c
            accumulating_bytes = 0
            for func in self.test_case.functions:
                i = 0
                count = 0
                orig_len = len(func._all_bb)
                prev_terminators = None
                while count < orig_len:
                    bb = func._all_bb[i]
                    if bb.terminators == [] or bb.name == ".reset_phr":
                        i += 1
                        count += 1
                        continue
                    last_inst = bb.terminators[0]
    
                    # If last inst is a conditional branch => pad
                    if last_inst.category == "BASE-COND_BR":
                        inst_offset = last_inst.section_offset + accumulating_bytes
                        inst_address = code_base_address + inst_offset
                        # check pc[5] of the instruction
                        pc5_inst = inst_address & (0b100000)

                        if not pc5_inst: # PC[5]=1 => pad to make PC[5] = 0
                            # calculate number of NOPs needed to cause carry to 6th bit
                            nop_num = 32 - (inst_address & 0b11111)
                            padding_block = BasicBlock(f".before{bb.name}")
                            for _ in range(nop_num):
                                nop_inst = Instruction(name="nop", category="BASE-NOP")
                                padding_block.insert_after(padding_block.start, nop_inst)
                            func._all_bb.insert(i, padding_block)
                            i += 2  # To skip the newly added block
                            count += 1
                            accumulating_bytes += nop_num   

                    i += 1    
                    count += 1
                    prev_terminators = bb.terminators

            # re-parse testcase to commit the changes
            self.printer.print(self.test_case, asm_file)
            new_asm = """"""
            with open(asm_file, "r") as input_asm:
                found = False
                for line in input_asm.readlines():
                    if ".exit_0:" in line:
                        new_asm += line
                        new_asm += ".macro.measurement_end: nop qword ptr [rax + 0xff]\n"
                        new_asm += "jmp .test_case_exit\n"
                        new_asm += ".section .data.main\n"
                        new_asm += ".test_case_exit:\n"
                        break
                    if ".bb_0.entry:" in line:
                        continue
                    new_asm += line
            with open(asm_file, "w") as input_asm:
                input_asm.write(new_asm)
            self.test_case = self.asm_parser.parse_file(asm_file)


        #build testcase again


        return self.test_case

        # TODO: debug this
        bin_file = asm_file[:-4]
        obj_file = bin_file + ".o"


        if disable_assembler:
            return self.test_case

        


        bin_file = asm_file[:-4]
        obj_file = bin_file + ".o"
        self.assemble(asm_file, obj_file, bin_file)
        # TODO build here dispatch table using offsets of each label
        self.test_case.bin_path = bin_file
        self.test_case.obj_path = obj_file

        self.get_elf_data(self.test_case, obj_file)

        return self.test_case

    def create_test_case_with_training(self, path, input_path, disable_assembler = False):
        # self.create_test_case(path, disable_assembler)
        shutil.copy(path, path+".org.version")
        parsed_testcase = parse_testcase(path)
        parsed_input = parse_single_input(input_path)
        new_testcase = build_test_case(parsed_testcase, parsed_input)
        with open(path, "w") as f:
            f.write(new_testcase)
        
        res = self.asm_parser.parse_file(path)


        return res
    
    def create_test_case_from_template(self, template: str) -> TestCase:
        self.update_seed()

        if self.parsed_template:
            test_case = deepcopy(self.parsed_template)
        else:
            test_case = self.asm_parser.parse_file(template)
            self.parsed_template = deepcopy(test_case)

        self.test_case = test_case
        for func in test_case.functions:
            for bb in func:
                for instr in bb:
                    instr.is_from_template = True
        
        self.expand_template(test_case)
        for p in self.passes:
           p.run_on_test_case(self.test_case)

        asm_file = 'generated.asm'
        self.printer.print(self.test_case, asm_file)
        test_case.asm_path = asm_file

        bin_file = asm_file[:-4]
        obj_file = bin_file + ".o"
        self.assemble(asm_file, obj_file, bin_file)
        self.test_case.bin_path = bin_file
        self.test_case.obj_path = obj_file

        self.test_case.symbol_table = []
        self.get_elf_data(self.test_case, obj_file)
        return test_case

    @staticmethod
    def assemble(asm_file: str, obj_file: str, bin_file: str) -> None:
        """Assemble the test case into a stripped binary"""

        def pretty_error_msg(error_msg):
            with open(asm_file, "r") as f:
                lines = f.read().split("\n")

            msg = "Error appeared while assembling the test case:\n"
            for line in error_msg.split("\n"):
                line = line.removeprefix(asm_file + ":")
                line_num_str = re.search(r"(\d+):", line)
                if not line_num_str:
                    msg += line
                else:
                    parsed = lines[int(line_num_str.group(1)) - 1]
                    msg += f"\n  Line {line}\n    (the line was parsed as {parsed})"
            return msg

        try:
            out = run(f"as {asm_file} -o {obj_file}", shell=True, check=True, capture_output=True)
        except CalledProcessError as e:
            error_msg = e.stderr.decode()
            if "Assembler messages:" in error_msg:
                print(pretty_error_msg(error_msg))
            else:
                print(error_msg)
            raise e
        finally:
            pass
            # run(f"rm {patched_asm_file}", shell=True, check=True)

        output = out.stderr.decode()
        if "Assembler messages:" in output:
            print("WARNING: [generator]" + pretty_error_msg(output))

        run(f"cp {obj_file} {bin_file}", shell=True, check=True)
        run(f"strip --remove-section=.note.gnu.property {bin_file}", shell=True, check=True)
        run(f"objcopy {bin_file} -O binary {bin_file}", shell=True, check=True)

    @abc.abstractmethod
    def get_elf_data(self, test_case: TestCase, obj_file: str) -> None:
        pass

    def create_actors(self, test_case: TestCase) -> None:

        def pte_properties_to_mask(properties: dict, type_: int) -> int:
            """
            Converts a dictionary of PTE properties to a bitmask, later used to set the attributes
            of faulty pages in the executor.
            If properties['randomized'] is set to True, each bit has a chance of retaining its
            default value. Otherwise, the mask is created with the exact values from the dictionary.
            """

            bits = self.target_desc.pte_bits if type_ == 0 else self.target_desc.epte_bits

            # calculate the probability of a bit being set to its default value
            probability_of_default = 0.0
            if properties['randomized']:
                count_non_default = 0
                for bit_name in bits:
                    if bits[bit_name][1] != properties[bit_name]:
                        count_non_default += 1
                probability_of_default = count_non_default / len(properties)

            # create the mask
            mask = 0
            for bit_name in bits:
                bit_offset, default_value = bits[bit_name]

                # transform non_executable to executable
                if bit_name == "non_executable":
                    p_value = not properties["executable"]
                else:
                    p_value = properties[bit_name]

                if random.random() < probability_of_default:
                    p_value = default_value

                bit_value = 1 if p_value else 0
                mask |= bit_value << bit_offset
            return mask

        for name, desc in CONF._actors.items():
            # determine the actor mode of execution
            if desc['mode'] == "host":
                mode = ActorMode.HOST
            elif desc['mode'] == "guest":
                mode = ActorMode.GUEST
            else:
                assert False, f"Invalid actor mode: {desc['mode']}"

            if desc['privilege_level'] == "kernel":
                pl = ActorPL.KERNEL
            elif desc['privilege_level'] == "user":
                pl = ActorPL.USER
            else:
                assert False, f"Invalid actor privilege_level: {desc['privilege_level']}"

            # create the actor
            if name == "main":
                actor = test_case.actors["main"]
            else:
                id_ = 0  # will be assigned later by the ELF parser
                actor = Actor(mode, pl, id_, name)

            # create a PTE mask to be assigned to the faulty area of actors' sandboxes
            actor.data_properties = pte_properties_to_mask(desc["data_properties"], 0)
            if actor.mode == ActorMode.GUEST:
                actor.data_ept_properties = pte_properties_to_mask(desc["data_ept_properties"], 1)

            # assign observer properties (used by non-interference contracts)
            actor.observer = desc['observer']

            # check for duplicates (this should never be possible, but just in case)
            assert name not in test_case.actors or test_case.actors[name] == actor, "Duplicate actr"

            # add the actor to the test case
            test_case.actors[name] = actor

    @abc.abstractmethod
    def generate_function(self, name: str, owner: Actor, parent: TestCase) -> Function:
        pass

    @abc.abstractmethod
    def generate_instruction(self, spec: InstructionSpec) -> Instruction:
        pass

    def generate_operand(self, spec: OperandSpec, parent: Instruction) -> Operand:
        generators = {
            OT.REG: self.generate_reg_operand,
            OT.MEM: self.generate_mem_operand,
            OT.IMM: self.generate_imm_operand,
            OT.LABEL: self.generate_label_operand,
            OT.AGEN: self.generate_agen_operand,
            OT.FLAGS: self.generate_flags_operand,
            OT.COND: self.generate_cond_operand,
        }
        return generators[spec.type](spec, parent)

    @abc.abstractmethod
    def generate_reg_operand(self, spec: OperandSpec, parent: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_mem_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_imm_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_label_operand(self, spec: OperandSpec, parent: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_agen_operand(self, _: OperandSpec, __: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_flags_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def generate_cond_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        pass

    @abc.abstractmethod
    def expand_template(self, test_case: TestCase) -> None:
        pass

    @abc.abstractmethod
    def add_terminators_in_function(self, func: Function):
        pass

    @abc.abstractmethod
    def add_instructions_in_function(self, func: Function):
        pass

    @abc.abstractmethod
    def add_required_symbols(self, test_case: TestCase):
        pass

def sample_successor_count(min_successors, max_successors):
    raise NotImplementedError


# ==================================================================================================
# ISA-independent Generators
# ==================================================================================================
class RandomGenerator(ConfigurableGenerator, abc.ABC):
    """
    Implements an ISA-independent logic of random test case generation.
    Subclasses are responsible for the ISA-specific parts.
    """
    def __init__(self, instruction_set: InstructionSet, seed: int):
        super().__init__(instruction_set, seed)
        uncond_name = self.get_unconditional_jump_instruction().name.lower()

        #TODO: how is this indpendent of ISA => fix this?
        self.cond_branches = \
            [i for i in self.control_flow_instructions if (uncond_name not in i.name.lower() and i.name.lower()[0] == 'j')] # jX. but not jmp
        self.indirect_branches = [i for i in self.control_flow_instructions if "BASE-UNCOND_BR-INDIRECT" == i.category and i.has_mem_operand] 
    
    def generate_function(self, label: str, owner: Actor, parent: TestCase):
        """ Generates a random DAG of basic blocks within a function """
        func = Function(label, owner)

        # Define the maximum allowed number of successors for any BB
        if self.instruction_set.has_indirect_branch:
            max_successors = CONF.max_successors_per_bb #if CONF.max_successors_per_bb < 2 else 2
        elif self.instruction_set.has_conditional_branch:
            max_successors = CONF.max_successors_per_bb if CONF.max_successors_per_bb < 2 else 2
        else:
            max_successors = 1

        min_successors = min(CONF.min_successors_per_bb, max_successors)

        assert min_successors <= max_successors, "min_successors_per_bb > max_successors_per_bb"
        assert min_successors >= 0, "min_successors_per_bb < 0"
        # Create basic blocks

        assert CONF.min_bb_per_function <= CONF.max_bb_per_function, "min_bb_per_function > max_bb_per_function"
        assert CONF.min_bb_per_function >= 0, "min_successors_per_bb < 0"

        if CONF.min_bb_per_function >= CONF.max_bb_per_function:
            node_count = CONF.min_bb_per_function
        else:
            node_count = random.randint(CONF.min_bb_per_function, CONF.max_bb_per_function)
        
        func_name = label.removeprefix(".function_")
        nodes = [BasicBlock(f".bb_{func_name}.{i}") for i in range(node_count)]


        if CONF.dont_allow_ret_in_first_function and  func_name == "0":
            min_successors = 1 # NOTE: allow ret_in_first
        # Connect BBs into a graph
        for i in range(node_count):
            current_bb = nodes[i]

            # the last node has only one successor - exit
            if i == node_count - 1:
                current_bb.successors = [func.exit]
                break

            # the rest of the node have a random number of successors
        
            successor_count = self.sample_successor_count(min_successors, max_successors)
            if successor_count + i > node_count:
                # the number is adjusted to the position when close to the end
                successor_count = node_count - i
            
            if successor_count != 0:
            # one of the targets (the first successor) is always the next node - to avoid dead code
                current_bb.successors.append(nodes[i + 1]) # TODO: in indirect we don't need necesarily the next one (but maybe for avoiding dead code) (could also be useful for return speculation)

                # all other successors are random, selected from next nodes
                options = nodes[i + 2:]
                options.append(func.exit)
                for _ in range(1, successor_count):
                    target = random.choice(options)
                    options.remove(target)
                    current_bb.successors.append(target)

        # only main_function would end with a direct jmp to the exit, all others would have return
        if int(func_name) == 0:
            func.exit.terminators = [
                self.get_unconditional_jump_instruction().add_op(LabelOperand(parent.exit.name))
            ]
        else:
            func.exit.terminators = [
                self.get_return_instruction()
                ]
        # Finalize the function
        func.extend(nodes) # just adds to the list
        return func

    def generate_instruction(self, spec: InstructionSpec) -> Instruction:
        # fill up with random operands, following the spec
        inst = Instruction.from_spec(spec)

        # generate explicit operands
        for operand_spec in spec.operands:
            operand = self.generate_operand(operand_spec, inst) # NOTE: is this just choosing of operands?
            inst.operands.append(operand)

        # note: where we implicit sets the source?

        # generate implicit operands
        for operand_spec in spec.implicit_operands:
            operand = self.generate_operand(operand_spec, inst) # NOTE: what is it implicit?
            inst.implicit_operands.append(operand)

        return inst

    def generate_reg_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        reg_type = spec.values[0]
        if reg_type == 'gpr':  # deprecated?
            choices = self.target_desc.registers[spec.width]
        elif reg_type == "simd":  # deprecated?
            choices = self.target_desc.simd_registers[spec.width]
        else:
            choices = spec.values

        reg = random.choice(choices)
        return RegisterOperand(reg, spec.width, spec.src, spec.dest)

    def generate_mem_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        if spec.values:
            address_reg = random.choice(spec.values)
        else:
            address_reg = random.choice(self.target_desc.registers[64])
        return MemoryOperand(address_reg, spec.width, spec.src, spec.dest)

    def generate_imm_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        # generate bitmask
        if spec.values and spec.values[0] == "bitmask":
            # FIXME: this implementation always returns the same bitmask
            # make it random
            value = str(pow(2, spec.width) - 2)
            return ImmediateOperand(value, spec.width)

        # generate from a predefined range
        if spec.values:
            assert "[" in spec.values[0], spec.values
            range_ = spec.values[0][1:-1].split("-")
            if range_[0] == "":
                range_ = range_[1:]
                range_[0] = "-" + range_[0]
            assert len(range_) == 2
            value = str(random.randint(int(range_[0]), int(range_[1])))
            ImmediateOperand(value, spec.width)

        # generate from width
        if spec.signed:
            range_min = pow(2, spec.width - 1) * -1
            range_max = pow(2, spec.width - 1) - 1
        else:
            range_min = 0
            range_max = pow(2, spec.width) - 1
        value = str(random.randint(range_min, range_max))
        return ImmediateOperand(value, spec.width)

    def generate_label_operand(self, spec: OperandSpec, parent: Instruction) -> Operand:
        return LabelOperand("")  # the actual label will be set in add_terminators_in_function

    def generate_agen_operand(self, spec: OperandSpec, __: Instruction) -> Operand:
        n_operands = random.randint(1, 3)
        reg1 = random.choice(self.target_desc.registers[64])
        if n_operands == 1:
            return AgenOperand(reg1, spec.width)

        reg2 = random.choice(self.target_desc.registers[64])
        if n_operands == 2:
            return AgenOperand(reg1 + " + " + reg2, spec.width)

        imm = str(random.randint(0, pow(2, 16) - 1))
        return AgenOperand(reg1 + " + " + reg2 + " + " + imm, spec.width)

    def generate_flags_operand(self, spec: OperandSpec, parent: Instruction) -> Operand:
        cond_op = parent.get_cond_operand()
        if not cond_op:
            return FlagsOperand(spec.values)

        flag_values = self.target_desc.branch_conditions[cond_op.value]
        if not spec.values:
            return FlagsOperand(flag_values)

        # combine implicit flags with the condition
        merged_flags = []
        for flag_pair in zip(flag_values, spec.values):
            if "undef" in flag_pair:
                merged_flags.append("undef")
            elif "r/w" in flag_pair:
                merged_flags.append("r/w")
            elif "w" in flag_pair:
                if "r" in flag_pair:
                    merged_flags.append("r/w")
                else:
                    merged_flags.append("w")
            elif "cw" in flag_pair:
                if "r" in flag_pair:
                    merged_flags.append("r/cw")
                else:
                    merged_flags.append("cw")
            elif "r" in flag_pair:
                merged_flags.append("r")
            else:
                merged_flags.append("")
        return FlagsOperand(merged_flags)

    def generate_cond_operand(self, spec: OperandSpec, _: Instruction) -> Operand:
        cond = random.choice(list(self.target_desc.branch_conditions))
        return CondOperand(cond)

    def expand_template(self, test_case: TestCase):
        instr_to_expand: List[Tuple[Instruction, BasicBlock, str]] = []
        for func in test_case.functions:
            for bb in func:
                for instr in bb:
                    if instr.name == "macro" and instr.operands[0].value == ".random_instructions":
                        instr_to_expand.append((instr, bb, func.owner.name))

        for inst, bb, a_name in instr_to_expand:
            operands = inst.operands[1].value.split(".")
            assert len(operands) >= 3 and len(operands) <= 5
            n_instr = int(operands[1])
            n_mem = int(operands[2])
            predecessor = inst.previous

            # determine the instruction set for this actor
            blocklist = CONF._actors[a_name]["instruction_blocklist"]
            # NOTE: why checking multiple times about block list?
            non_memory_access_instructions = \
                [i for i in self.non_memory_access_instructions if i.name not in blocklist]
            store_instructions = [i for i in self.store_instructions if i.name not in blocklist]
            load_instruction = [i for i in self.load_instruction if i.name not in blocklist]
            call_instructions = [i for i in self.call_instructions if i.name not in blocklist]
            # replace the macro with random instructions
            bb.delete(inst)
            for _ in range(n_instr):
                spec = self._pick_random_instruction_spec(non_memory_access_instructions,
                                                          store_instructions,
                                                            load_instruction,
                                                            call_instructions,
                                                          n_mem / n_instr)
                inst = self.generate_instruction(spec)
                if predecessor:
                    bb.insert_after(predecessor, inst)
                else:
                    bb.insert_before(bb.get_first(), inst)

    def add_terminators_in_function(self, func: Function):

        def add_fallthrough(bb: BasicBlock, destination: BasicBlock):
            # create an unconditional branch (jmp) and add it
            terminator = self.get_unconditional_jump_instruction()
            terminator.operands = [LabelOperand(destination.name)]
            bb.insert_terminator(terminator)

        # TODO: calculate the index in indirect target table. (Sum amount of indirect successors before it)
        for bb in func:
            if len(bb.successors) == 0:
                # Return instruction
                # NOTE: <Place-Holder> --- here we can sample a change in ret-addr
                # NOTE: <Place-Holder> --- here we can also put IBPB 
                terminator = self.get_return_instruction()
                bb.insert_terminator(terminator)

            elif len(bb.successors) == 1:
                # Unconditional branch
                dest = bb.successors[0]
                if dest == func.exit:
                    # NOTE: What if we want a direct jmp to the exit?
                    # DON'T insert a branch to the exit
                    # the last basic block always falls through implicitly
                    continue
                add_fallthrough(bb, dest)

            elif len(bb.successors) == 2 and self.cond_branches:
                # Conditional branch
                spec = random.choice(self.cond_branches)
                # NOTE: if cbp seperation is enforced, can't use "jrcxz"
                # because we add NOPs padding and it has only a short jump option in x86-64
                # replace with an equivalent option
                if spec.name == "jrcxz" and CONF.enforce_cbp_seperation:
                    mov = Instruction("mov", "BASE-DATAXFER")
                    mov.operands.append(RegisterOperand("rcx", 64, True, False))
                    mov.operands.append(RegisterOperand("rcx", 64, False, True))
                    bb.insert_after(bb.end, mov)
                    spec = [i for i in self.cond_branches if i.name.lower() == "jz"][0]
                terminator = self.generate_instruction(spec) # notes: sets all operands
                label = terminator.get_label_operand()
                assert label
                label.value = bb.successors[0].name
                bb.insert_terminator(terminator)

                add_fallthrough(bb, bb.successors[1])
            else: # len(bb.successors) > 2 or (len(bb.successors) == and !self.indirect_branches):
                # Indirect jmp spec
                spec = None
                for i in self.indirect_branches:
                    if i.name.lower() == "jmp":
                        spec = i
                        break
                if CONF.allow_indirect_calls and random.random() > 0.7: # give precedence to indirect jmps
                    spec = random.choice(self.indirect_branches)
                
                terminator = self.generate_instruction(spec)
                # check for memory operand
                
                # TODO: can also put reg sandboxing(to take valid addresses) here 
                bb.insert_terminator(terminator)
                
                func.dispatch_table.add_jmp(bb.name, bb.successors)
                # raise NotSupportedException()
                

                # TODO: if this is an indirect call add a fallthrough to the next BB
                if spec.name.lower() == "call":
                    # add a fallthrough to the next BB
                    if bb.successors[0] == func.exit:
                        continue
                    add_fallthrough(bb, bb.successors[0]) 

    def add_instructions_in_function(self, func: Function):
        # evenly fill all BBs with random instructions
        bb_list = func[:]
        func_name = func.name.removeprefix(".function_")
        reachable_functions = [f for f in self.test_case.functions if func.owner == f.owner] # can jump because have been defined before (but only in the same owner)
        for _ in range(0, CONF.program_size):
            bb_i = random.choice(range(len(bb_list)))
            bb = bb_list[bb_i]

            # need to decide possible outcomes (all func_j j>i, and every label in bb)
            # call to bbs that after the current one or to start of other functions

            reachable_bbs = [calle_func.get_first_bb() for calle_func in reachable_functions]
            # if int(func_name) != 0: # if not the main function -- allow inner
            #    reachable_bbs +=  [_bb for _bb in bb_list[bb_i+1:] if _bb != func.exit]
            
            if not reachable_bbs:
                call_instructions = []
            else:
                call_instructions = self.call_instructions
            spec = self._pick_random_instruction_spec(self.non_memory_access_instructions,
                                                      self.store_instructions,
                                                      self.load_instruction,
                                                      call_instructions, # only direct calls
                                                      CONF.avg_mem_accesses / (CONF.program_size*CONF.max_function_per_actor))
            inst = self.generate_instruction(spec)
            
            # TODO: should be in a pass 
            # NOTE: a patch for a direct call for selecting a destination
            if spec in self.call_instructions:
                destination = random.choice(reachable_bbs) # sample destination
                inst.operands = [LabelOperand(destination.name)]
                # NOTE: just a patch to allow replacing call with push+jmp. (to be deleted later)
                if random.random() < CONF.use_call_alternative_probability: # whether to switch to a call alternative
                   # use alternative
                    call_alternative_gadget, nops = self.get_call_alternative_instructions()
                    for alt_inst in call_alternative_gadget[:-1]:
                        bb.insert_after(bb.get_last(), alt_inst)  

                    inst = call_alternative_gadget[-1] # the last instruction is the jmp
                    inst.operands = [LabelOperand(destination.name)] # set the destination
                    bb.insert_after(bb.get_last(), inst)
                    for nop in nops:
                        bb.insert_after(bb.get_last(), nop)
                    continue
        
            bb.insert_after(bb.get_last(), inst)

    def _pick_random_instruction_spec(self,
                                      non_memory_access_instructions: List,
                                      store_instructions: List,
                                      load_instructions: List,
                                      call_instructions: List,
                                      memory_access_probability: float = 0.0) -> InstructionSpec:
        # ensure the requested avg. number of mem. accesses
        search_for_memory_access = random.random() < memory_access_probability

        # TODO: call DOES perform a memory access (as it does have memory access)
        if not search_for_memory_access:
            if random.random() > 0.85: #
                # 50% probability of a non-memory access instruction
                # NOTE: this is a hack to allow calls to be generated
                if call_instructions:
                    return random.choice(call_instructions)
            return random.choice(non_memory_access_instructions)

        if store_instructions:
            search_for_store = random.random() < 0.5  # 50% probability of stores
        else:
            search_for_store = False

        if search_for_store:
            return random.choice(store_instructions)

        return random.choice(load_instructions)
    
    # NOTE: should not be here - just dropped it here

    def sample_successor_count(self, min_successors: int, max_successors: int) -> int:
        """
        Samples a random number of successors for a basic block.
        First select between the types of successors, then sample the number of successors (for indirect)
        Thus enlarge the number of successors for indirect branches, won't affect the selection of other branches.
        """
        options ={"ret":1, "direct":0.5, "cond": 2, "indirect": 3} # weights
        mapping ={"ret" :0, "direct": 1, "cond": 2, "indirect": 3} # num of successors

        if min_successors > 0:
            del options["ret"]
        if max_successors < 2 or not self.instruction_set.has_indirect_branch:
            del options["indirect"]
        if max_successors <= 1 or not self.instruction_set.has_conditional_branch:
            del options["cond"]

        val = random.choices(list(options.keys()), weights=options.values(), k=1)[0]
        if val =="indirect":
            return random.randint(2, max_successors)
        else:
            return mapping[val]
        return random.randint(min_successors, max_successors)
    @abc.abstractmethod
    def get_return_instruction(self) -> Instruction:
        pass

    @abc.abstractmethod
    def get_unconditional_jump_instruction(self) -> Instruction:
        pass
    
    @abc.abstractmethod
    def get_call_alternative_instructions(self) -> List[Instruction]:
        pass

    @abc.abstractmethod
    def get_security_premitives_instructions(self) -> List[Instruction]:
        """ Returns a list of security premitives instructions """
        pass
    
    # TODO: defintely should not be here, also as a function
    # NOTE: should not be used in Prime+Probe
    @abc.abstractmethod
    def get_clflush_rsp(self) -> Instruction:
        """ Returns an instruction that flushes from the cache the address that RSP points to."""
        pass


    def add_required_symbols(self, test_case: TestCase):
        # add measurement_start and measurement_end symbols
        func_main = test_case.functions[0]
        assert func_main.owner == test_case.actors["main"]

        bb_first = func_main[0]
        instr = Instruction("macro", category="MACRO") \
            .add_op(LabelOperand(".measurement_start")) \
            .add_op(LabelOperand(".noarg"))
        bb_first.insert_before(bb_first.get_first(), instr)

        bb_last = func_main.exit
        instr = Instruction("macro", category="MACRO") \
            .add_op(LabelOperand(".measurement_end")) \
            .add_op(LabelOperand(".noarg"))
        bb_last.insert_after(bb_last.get_last(), instr)
