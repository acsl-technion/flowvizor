from __future__ import annotations
import os
from pathlib import Path 
import numpy as np
import argparse
import re
import logging

import time, functools, inspect, atexit, threading
from collections import defaultdict

from .config import CONF
import shutil
from .interfaces import *
PAGE_SIZE = 4096
MACRO_STACK_SIZE = 64
UNDERFLOW_PAD_SIZE = (PAGE_SIZE - MACRO_STACK_SIZE)
MAIN_AREA_SIZE = PAGE_SIZE
FAULTY_AREA_SIZE = PAGE_SIZE
GPR_SUBREGION_SIZE = 64  # 8 64-bit GPRs
SIMD_SUBREGION_SIZE = 256  # 8 256-bit YMMs
REG_INIT_AREA_SIZE = (GPR_SUBREGION_SIZE + SIMD_SUBREGION_SIZE)
OVERFLOW_PAD_SIZE = (PAGE_SIZE - REG_INIT_AREA_SIZE)
SANDBOX_DATA_SIZE = MAIN_AREA_SIZE + FAULTY_AREA_SIZE + 2 * PAGE_SIZE

## INPUT PARSING:
InputFragment = np.dtype(
    [
        ('main', np.uint64, MAIN_AREA_SIZE // 8),
        ('faulty', np.uint64, FAULTY_AREA_SIZE // 8),
        ('gpr', np.uint64, GPR_SUBREGION_SIZE // 8),
        ('simd', np.uint64, SIMD_SUBREGION_SIZE // 8),
        ('padding', np.uint64, (4096 - REG_INIT_AREA_SIZE) // 8),
    ],
    align=False,
)
# process the original value
def patch_flags(flags: np.uint64) -> np.uint64:
    return (flags & np.uint64(2263)) | np.uint64(2)


#---------------------------Backup testcase inputs ---------------------------------------
BACKUP_REGS_PUSH = """
push rax  
push rbx  
push rcx  
push rdx  
push rsi  
push rdi  
pushfq
push rsp
"""

BACKUP_REGS_POP = """
pop rsp
popfq
pop rdi  
pop rsi  
pop rdx  
pop rcx  
pop rbx  
pop rax
"""
#---------------------------Send context inputs ---------------------------------------
READ_REGS = """
mov rax, {rflags}
push rax
mov rax, {rax}
mov rbx, {rbx}
mov rcx, {rcx}
mov rdx, {rdx}
mov rsi, {rsi}
mov rdi, {rdi}
popfq

""" 

#---------------------------Reset State  ---------------------------------------
RESET_INDIRECT_BRANCHES ="""
#clear phr
#mov rcx,200
#.l_clearPHR:
#nop
#loop .l_clearPHR
#.continue:
# clear ibpb and btb
mov rcx, 73           
#  Set EAX to 1 to issue an IBPB
mov rax, 1             
# Clear the upper 32 bits (EDX = 0)

xor rdx, rdx
wrmsr

"""

RESET_STATE = RESET_INDIRECT_BRANCHES

#--------------------------
CONTEXT_BODY_HEADER_LABEL= ".l_body_context"
TEST_BODY_HEADER_LABEL=".l_body_test"
OUTER_MAIN_START_LABEL = '.start_all'


JMP_ENTRANCE = f""".function_0:
jmp {OUTER_MAIN_START_LABEL}
"""

registers = ["rax","rbx","rcx","rdx", "rsi", "rdi","rflags"]

TRAINING_REPETITIONS = 1


#---------------------------Parse Inputs-------------------------------------------------
def parse_inputs(inputs_dir, first_id, last_id):
    all_inputs ={} # input_id: parsed_input_dict ({names:values}) 

    # Get original inputs to all_inputs
    for file_name in os.listdir(inputs_dir):
        if not file_name.startswith('input_'):
            continue
        idx = int(file_name.split('_')[1].split('.bin')[0])
        if idx < first_id: #and idx <last_id:
            #all_inputs[idx] = os.path.join(inputs_dir,file_name) # basically it's just input__idx.bin
            with open(os.path.join(inputs_dir,file_name), "rb") as input_file:
            # with open(all_inputs[idx],"rb") as input_file:
                #very dumb way
                obj = np.ndarray((1,), InputFragment, None, 0, None, None)  # type: ignore
                #obj.data_size = (MAIN_AREA_SIZE + FAULTY_AREA_SIZE + REG_INIT_AREA_SIZE) // 8

                contents = np.fromfile(input_file, dtype=np.uint64)
                actor_start = 0 * obj.itemsize // 8
                actor_end = actor_start + obj.itemsize//8
                
                obj[0].view((np.uint64, obj[0].itemsize // 8))[:] = contents[actor_start:actor_end]
                logging.debug(f"{'='*10}Input {idx}:{'='*10}")
                registers_dict = {}
                for i,reg in enumerate(registers):
                    reg_val = obj[0]['gpr'][i]
                    registers_dict[reg] = hex(reg_val) #adds 0x'val'
                    logging.debug(f"{reg}: {registers_dict[reg]}")
                logging.debug("\n"*3)

                #set rflags explicit
                registers_dict['rflags'] = hex(patch_flags(obj[0]['gpr'][6]))
            all_inputs[idx] = registers_dict

    return dict(sorted(all_inputs.items())) #sort dict by input idx                


def parse_single_input(input_path):
    registers_dict = {}
    with open(input_path, "rb") as input_file:
        # with open(all_inputs[idx],"rb") as input_file:
            #very dumb way
        obj = np.ndarray((1,), InputFragment, None, 0, None, None)  # type: ignore
        #obj.data_size = (MAIN_AREA_SIZE + FAULTY_AREA_SIZE + REG_INIT_AREA_SIZE) // 8

        contents = np.fromfile(input_file, dtype=np.uint64)
        actor_start = 0 * obj.itemsize // 8
        actor_end = actor_start + obj.itemsize//8
        
        obj[0].view((np.uint64, obj[0].itemsize // 8))[:] = contents[actor_start:actor_end]
        for i,reg in enumerate(registers):
            reg_val = obj[0]['gpr'][i]
            registers_dict[reg] = hex(reg_val) #adds 0x'val'

        #set rflags explicit
        registers_dict['rflags'] = hex(patch_flags(obj[0]['gpr'][6]))

    return registers_dict

#---------------------------Parse Testcase--------------------------------------------------
def parse_testcase(testcase_path):
    parts = {"intro":"""""","body":"""""", "end" : """""", "branch_clause":""""""} # intro, body, end
    with open(testcase_path, "r") as input_asm:

        pos = "intro"
        for line in input_asm.readlines():
            if '.function_0:' in line:
                #not best practice (want to do this manually for seperating between)
                continue
            if 'measurement_start' in line:
                pos = "body"
                continue
            if '.section .data.main' in line and (pos == "body" or pos=="branch_clause"):
                pos = "end"
            if '.function_end' in line:
                continue #TODO: also not
            if 'measurement_end' in line:
                continue #skip it (so won't be overriden)
            if 'branch_clause:' in line:
                pos = 'branch_clause'
            #TODO: do this smarter
            if '.end_func' in line:
                continue

            parts[pos] +=  line 

    for k,v in parts.items():
        print("{}:{}".format(k,v))
    
    return parts


#---------------------------Build Testcase-------------------------------------------------
def build_test_case(structure, body_instructions_testcase, body_instructions_context ,inner_inputs):
    # TODO: think about a better solution, maybe change inputs. (of testcase and instructions)
    # TODO: seperate 
    

    # TODO: still need to fix problem with fitting test
    # num_of_labels = 0
    # while f'.l{num_of_labels}:' in parts["body"]:
        # num_of_labels += 1
    for line in body_instructions_context:
        if line.strip().startswith("."): # label
            label_name = line.strip().split(':')[0]
            # TODO: should be using regex
            for idx, line_to_fix in enumerate(body_instructions_testcase):
                if label_name in line_to_fix:
                    body_instructions_testcase[idx] = line_to_fix.replace(label_name, label_name+"11")
    # for i in range(0, num_of_labels):
        # body_parts["test"] = re.sub(rf'\.l{i}(?!\d)', f'.l{i+num_of_labels}', body_parts["test"])

    nl ='\n'
    body_parts={}
    body_parts["context"] =f"""
{CONTEXT_BODY_HEADER_LABEL}:
{nl.join(body_instructions_context)}
ret
"""

    body_parts["test"] =f"""
{TEST_BODY_HEADER_LABEL}:
{nl.join(body_instructions_testcase)}
ret
"""

    output_content =""""""
    output_content += structure["intro"]
        #build testcase body procedure
        #inputs place
    output_content += JMP_ENTRANCE #also opens functions
    output_content += body_parts["context"]
    output_content += ".function_end:\n"
    #ADD branch clause

    output_content += structure["branch_clause"]

    #TODO: add nops
    output_content += ".function_1:"
    output_content += body_parts["test"]
    output_content += ".function_end1:\n"

    output_content += ".function_2:\n"
    output_content += f"{OUTER_MAIN_START_LABEL}:\n"
    output_content += BACKUP_REGS_PUSH
    output_content += RESET_STATE

    # add copy for registers -- need to check how to return to this rsp

    # labels_offset = num_of_labels+1

    for idx, registers in inner_inputs.items(): #[0 --- min_idx -1]
        output_content += f"### Input {idx}: ###" # just for debugging
        output_content += READ_REGS.format(**registers)
        #write mem?

        #replace labels
        """body_part = parts["body"]
        for i in range(0, num_of_labels):
            body_part = re.sub(rf'\.l{i}(?!\d)', f'.l{i+labels_offset}', body_part)
        labels_offset+=  num_of_labels"""   

        body_part = f"call {CONTEXT_BODY_HEADER_LABEL}\n"
        #add call to body header
        output_content += body_part

    #TODO-close: support same branch for 

    #now insert test case
    output_content += BACKUP_REGS_POP
    output_content += '.macro.measurement_start: nop qword ptr [rax + 0xff] \n'
    body_part = f"call {TEST_BODY_HEADER_LABEL}\n" 
    output_content += body_part
    output_content += '.macro.measurement_end: nop qword ptr [rax + 0xff] \n'
    output_content += ".function_end2: \n"
    output_content += structure["end"]

    return output_content

INNER_DIR_NAME = "test_violation"
def build_violation_dir(inputs_dir, first_id, second_id, working_dir="."):
    output_dir = os.path.join(working_dir,INNER_DIR_NAME)
    shutil.rmtree(output_dir, ignore_errors=True)
    os.makedirs(output_dir)
    first_input_file = f"input_{first_id:04d}.bin"
    second_input_file = f"input_{second_id:04d}.bin"

    shutil.copy(os.path.join(inputs_dir,first_input_file), os.path.join(output_dir,first_input_file))
    shutil.copy(os.path.join(inputs_dir,second_input_file), os.path.join(output_dir,second_input_file))

    return output_dir, [os.path.join(output_dir,first_input_file), os.path.join(output_dir,second_input_file)]


#---------------------------Parse Testcase--------------------------------------------------
def parse_testcase(testcase_path):
    # return just the body of the testcase (all the other would be added later)
    """
    Start is line after .macro.measurement_start: nop qword ptr [rax + 0xff]
    End is line before .exit_0:
    """
    body = """"""
    found_start = False

    with open(testcase_path, "r") as input_asm:
        for line in input_asm.readlines():
            if found_start:
                if ('.exit_0:' in line) or ('.test_case_exit:' in line):
                    break
                body += line
            if '.macro.measurement_start' in line:
                #not best practice (want to do this manually for seperating between)
                found_start = True
    return body
def build_test_case(testcase ,input_values):
    TEST_HEADERS = """# --------------------Test Header--------------------------------------------------
.intel_syntax noprefix
.test_case_enter:
.section .data.main
.function_0:
# ------------------------------------------------------------------------------
"""

    JUMP_TO_START = """jmp .start_all"""

    FUNCTION_NAME = """.l_body"""
    #NOTE: for 4_pc
    CLEAR_PHR = """# ---------------------Clear PHR--------------------------------------------------
push rcx
mov rcx, 200
.l_clearphr:
mfence
dec rcx
jne .l_clearphr

.continue:
mfence # for disabling nested here
pop rcx
# ------------------------------------------------------------------------------
"""

    testcase = testcase.replace(".exit_0", ".end_of_function")
    END_OF_FUNCTION = """# ---------------------End of function---------------------------------------------
.end_of_function:
test rax,rax # change flags
mfence
ret
# --------------------------------------------------------------------------------
"""
    TEST_BACKUP = """# ---------------------Test Backup--------------------------------------------------
.start_all:
# setup
push rax
push rbx
push rcx
push rdx
push rsi
push rdi
pushfq
# --------------------------------------------------------------------------------
"""
    
    TRAIN_CONTEXT = f"""mov rax, {input_values["rflags"]}
push rax
mov rax, {input_values["rax"]}
mov rbx, {input_values["rbx"]}
mov rcx, {input_values["rcx"]}
mov rdx, {input_values["rdx"]}
mov rsi, {input_values["rsi"]}
mov rdi, {input_values["rdi"]}
popfq
call {FUNCTION_NAME}
"""

    READ_INPUT = """# ---------------------Read Input--------------------------------------------------
popfq
pop rdi
pop rsi
pop rdx
pop rcx
pop rbx
pop rax
# --------------------------------------------------------------------------------
"""

    TEST = f"""# ----------------------Test--------------------------------------------------
mfence # note: for making sure bp is updated
.macro.measurement_start: nop qword ptr [rax + 0xff]
call .l_body
.function_end:
.macro.measurement_end: nop qword ptr [rax + 0xff]
# --------------------------------------------------------------------------------
"""
    END_OF_TEST = """.section .data.main
.test_case_exit:nop"""
    
    return TEST_HEADERS +JUMP_TO_START + "\n" + f"{FUNCTION_NAME}:\n" + \
        CLEAR_PHR + "\n" + testcase + END_OF_FUNCTION + "\n" + \
        TEST_BACKUP + "\n" + (TRAIN_CONTEXT + "\n\n") * TRAINING_REPETITIONS + \
        READ_INPUT + "\n" + TEST + "\n" + END_OF_TEST





# res underflow gadget
def rsb_underflow(length=16, reg="rdx"):
    """
    Generate a RSB underflow sequence for the given register.
    The length is the size of the ret sequence
    """
    if CONF.disable_rsb_underflow_prologue:
        return """"""
    assert reg != "rcx", "Cannot use rcx as it is used for loop counter" 
    
    # return """"""
    return f"""push rcx
push {reg}
mov rcx, {length}
lea {reg}, qword ptr [rip + .after_ret]
.loop_ret: 
push {reg}
ret
.after_ret:
lfence 
loop .loop_ret 
.after_loop:
pop {reg}
pop rcx
lfence
"""

def phr_reset():
    """
    Generate a PHR reset sequence.
    This is used to clear the PHR before executing the test case.
    """
    if CONF.disable_phr_reset:
        return """"""
    return """nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
push rcx
push rax
mov ecx, 12
call .lab_801
jmp .lab_805
.after_jmp_805:
# align nops
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
.lab_801:
call .lab_802
ret
.after_ret_801:
# 6 bytes
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
nop
.lab_802:
mov eax, 7
.lab_803:
jmp .lab_804
.after_jmp:
nop
.lab_804:
sub eax, 1
jnz .lab_803
.after_jmp_jnz:
sub ecx, 1
jnz .lab_801
.after_jmp_jnz_801:
ret
.lab_805:
lfence
pop rax
pop rcx
"""

def phr_reset_simple():
    """
    Generates a sequence of 200 loop iterations that sets the PHR to some
    fixed value. Used at the beginning of the test.
    note: this doesn't necessarily clears the PHR (i.e PHR=0..0), but just makes sure that 
    the PHR is the same for every input at the beginning of the test
    """
    if CONF.disable_phr_reset:
        return """"""
    return """.reset_phr_prologue:
push rcx
mov rcx, 200

.reset_phr:
nop
loop .reset_phr

.reset_phr_epilogue:
lfence
pop rcx
"""

def add_simple_phr_reset(test_case: TestCase, asm_file: str):
    new_asm = """"""
    found_start = False
    with open(asm_file, "r") as input_asm:
        for line in input_asm.readlines():
            if not found_start and ".bb_0.0" in line:
                continue
            if not found_start and '.macro.measurement_start' in line:

                found_start = True
                if not CONF.disable_phr_reset:
                    new_asm += line + phr_reset_simple() + "\r\n" + ".bb_0.0:\n"
                    continue
            new_asm += line                
    with open(asm_file, "w") as input_asm:
        input_asm.write(new_asm)

def build_indirect_dispatch_table(test_case: TestCase, asm_file : str):
    new_asm = """"""
    found_start = False
    entry_size = 8 # TODO: change not to magic number of 64 bit
    bb_size = 4 # TODO: change according to number in bb
    dispatch_table_offset = get_sandbox_addr(0,"dispatch_table") # diff from r14
    with open(asm_file, "r") as input_asm:
        for line in input_asm.readlines():
            if not found_start and '.macro.measurement_start' in line:

                found_start = True
                
                # add indirect table
                build_indirect = """"""
                
                build_indirect += "sub rsp, 8\r\n"
                build_indirect += "push rax\r\n"
                build_indirect += f"lea rax, qword ptr [rip + {test_case.functions[0].exit.name}]\r\n"
                build_indirect += f"mov qword ptr [rsp + 8], rax \r\n" # r14 is the dispatch table base address
                
                for func_index, func in enumerate(test_case):                                                    
                    dispatch_table = func.dispatch_table
                    current_table_offset = dispatch_table_offset + dispatch_table.get_offset()
                    entry_size = dispatch_table.get_entry_size()

                    for bb_index, bb in enumerate(func): # NOTE: for now support only one function 
                        entry_idx = dispatch_table.get_bb_index(bb.name)
                        if entry_idx < 0:
                            continue
                        bb_offset = entry_idx * entry_size
                        
                        for i,target in enumerate(dispatch_table.get_bb_targets(bb.name)):
                            if CONF.allow_indirect_branch_faults and random.random() > .8:
                                # TODO: should be something more specific to the environment (For example low 32 bits).
                                build_indirect += f"mov rax, 0xdeadbeef\r\n"  # invalid target address
                            else:
                                build_indirect += f"lea rax, qword ptr [rip + {target.name}]\r\n"
                            entry_offset = current_table_offset + bb_offset + i * entry_size
                            build_indirect += f"mov qword ptr [r14 + {entry_offset}], rax\r\n"

                build_indirect += "pop rax\r\n"
                new_asm += phr_reset() + "\r\n"
                new_asm += build_indirect
                if not CONF.disable_rsb_underflow_prologue:
                    new_asm += rsb_underflow(length=16, reg="rdx")
            new_asm += line                
    with open(asm_file, "w") as input_asm:
        input_asm.write(new_asm)


class MicroProf:
    """
    MicroProfiler: tracks how many times functions are called,
    their total runtime, and their maximum single-call runtime.
    """

    __slots__ = ("enabled", "lock", "stats", "per_callsite", "busy")

    def __init__(self, enabled: bool = False, per_callsite: bool = False):
        self.enabled = enabled              # global toggle
        self.lock = threading.Lock()         # thread-safety
        self.stats = defaultdict(lambda: {"calls": 0, "total_ns": 0, "max_ns": 0})
        self.per_callsite = per_callsite     # split stats by callsite
        self.busy = False

    def _label(self, base: str) -> str:
        """Return label: just function name, or function@file:line if per_callsite is enabled."""
        if not self.per_callsite:
            return base
        frame = inspect.currentframe().f_back.f_back  # caller of wrapped fn
        info = inspect.getframeinfo(frame)
        return f"{base}@{info.filename}:{info.lineno}:{info.function}"

    def _record(self, name: str, dur_ns: int):
        """Update stats for one call."""
        with self.lock:
            s = self.stats[name]
            s["calls"] += 1
            s["total_ns"] += dur_ns
            if dur_ns > s["max_ns"]:
                s["max_ns"] = dur_ns

    def timed(self, base_name: str):
        def wrap(fn):
            # unwrap if already wrapped
            original_fn = getattr(fn, "__microprof_original__", fn)

            @functools.wraps(original_fn)
            def inner(*args, **kwargs):
                if not self.enabled:
                    return original_fn(*args, **kwargs)

                lbl = self._label(base_name)
                t0 = time.perf_counter_ns()
                try:
                    return original_fn(*args, **kwargs)
                finally:
                    self._record(lbl, time.perf_counter_ns() - t0)

            # mark wrapper to avoid double wrapping
            inner.__microprof_wrapped__ = True
            inner.__microprof_original__ = original_fn
            return inner
        return wrap

    def wrap_attr(self, obj, attr: str, base_name: str | None = None):
        """Monkeypatch obj.attr with a profiled version."""
        fn = getattr(obj, attr)
        wrapped = self.timed(base_name or attr)(fn)
        setattr(obj, attr, wrapped)

    def report(self, top: int | None = None, only_count: set[str] | None = None):
        """Print profiling report sorted by total runtime."""
        only_count = only_count or set()

        items = sorted(
            self.stats.items(),
            key=lambda kv: kv[1]["total_ns"],
            reverse=True,
        )
        if top is not None:
            items = items[:top]

        print("\n==== MicroProf Report ====")
        for name, s in items:
            if name in only_count:
                print(f"{name:40s} calls={s['calls']:8d}")
            else:
                calls = s["calls"]
                total_ms = s["total_ns"] / 1e6
                avg_us = (s["total_ns"] / calls) / 1e3 if calls else 0.0
                max_ms = s["max_ns"] / 1e6
                print(f"{name:40s} calls={calls:8d}  total={total_ms:10.3f} ms  "
                    f"avg={avg_us:8.2f} µs  max={max_ms:8.3f} ms")
        print("==== End Report ====\n")

    def reset(self):
        """Clear all collected stats."""
        with self.lock:
            self.stats.clear()


PROF = MicroProf()

def auto_report_at_exit(top: int | None = None):
    atexit.register(lambda: PROF.report(top=top))
