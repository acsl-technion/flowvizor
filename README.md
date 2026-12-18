# Flowvizor

Flowvizor is the first fuzzer capable of testing indirect control-flow instructions for
speculative leaks in commercial CPUs.

It is built on top of [Revizor](https://github.com/microsoft/sca-fuzzer) and extends its contracts
with a **contract oracle**. The oracle simulates the Branch Prediction Unit (BPU). It predicts which
flows the CPU is expected to execute speculatively, so only these flows are considered.

Flowvizor is described in our uASC '27 paper, *"Enlighten the Black-box: Fuzzing Control Flow
Speculation with µarch Simulation"*. All evaluation scripts, traces, and artifacts are available in
[flowvizor-artifacts](https://github.com/acsl-technion/flowvizor-artifacts).

## Requirements

- An x86 machine running Linux on bare metal, with root access
- Python 3.9 or newer (tested with 3.10), `make` and `msr-tools`

Flowvizor should run on any x86 machine. We evaluated it on:

| Vendor | CPU | µarch |
|---|---|---|
| Intel | Core i5-12500 | Golden Cove |
| Intel | Core i7-12700 | Golden Cove |
| AMD | EPYC 7313P (branch `move_to_amd`) | Zen 3 |

The oracle simulates the BPU of Intel's Golden Cove.

## Installation

```sh
# 1. Clone
cd ~
git clone https://github.com/acsl-technion/flowvizor-sca-fuzzer.git

# 2. Python environment
sudo apt-get install python3 python3-venv
python3 -m venv ~/venv-revizor
source ~/venv-revizor/bin/activate
pip install revizor-fuzzer    # installs the dependencies

# 3. Kernel module
sudo apt-get install build-essential msr-tools
# building a kernel module requires kernel headers
sudo apt-get install linux-headers-$(uname -r) linux-headers-generic
# building the module
cd ~/flowvizor-sca-fuzzer/src/x86/executor
make uninstall                # an error is fine if no module is loaded
make clean
make
make install
```

After a reboot, run `make install` again.

To reduce measurement noise, disable Hyperthreading (SMT) and Turbo Boost in the BIOS. For the full
system configuration and any other installation issue, see
[Revizor's setup guide](https://github.com/microsoft/sca-fuzzer/blob/v1.3.2/docs/quick-start.md).

## Branches

`export_branch` is the default and the recommended starting point. The other branches hold the
versions used for specific evaluations and features:

| Branch | Purpose |
|---|---|
| `export_branch` | Main version of Flowvizor |
| `indirect-e2e` | End-to-end runtime measurements |
| `evaluation-mwait` | MBR success rate |
| `move_to_amd` | AMD support |
| `evaluation-cond-oracle` | Conditional Always-Mispredict compared with the oracle |

The kernel module differs between branches, so rebuild and reload it after switching (step 3 of the
installation).

For the evaluations that each branch supports, and how to run them, see
[flowvizor-artifacts](https://github.com/acsl-technion/flowvizor-artifacts).

## Usage

Run all commands from the main folder, with the Python environment active:

```sh
cd ~/flowvizor-sca-fuzzer
source ~/venv-revizor/bin/activate
```

### Fuzzing

```sh
./revizor.py fuzz \
  -s base.json \
  -c config.yaml \
  -n 100 \
  -i 20 \
  -w .
```

- `-n`: number of test cases
- `-i`: number of inputs for each test case
- `-w`: directory where violations are saved
- `--nonstop`: continue after the first violation (optional)

A minimal `config.yaml` for indirect branches:

```yaml
contract_observation_clause: ct
contract_execution_clause:
  - indirect

instruction_categories:
  - BASE-BINARY
  - BASE-CMOV
  - BASE-DATAXFER
  - BASE-LOGICAL
  - BASE-UNCOND_BR-INDIRECT
max_bb_per_function: 4
max_successors_per_bb: 4

x86_executor_enable_reset_on_start_of_round: true
```

### Reproducing a violation

```sh
./revizor.py reproduce \
  -s base.json \
  -c <violation>/reproduce.yaml \
  -t <violation>/program.asm \
  -i <violation>/input_*.bin
```

## Contracts and Oracles

A contract specifies known leaks. When the CPU leaks more than the contract expects, Flowvizor
reports a contract violation. A contract has two parts:

- **Observation clause**: the expected data disclosure of each instruction
- **Execution clause**: the expected speculative behavior of each instruction

Revizor records a contract that permits speculation with an **Always-Mispredict (AM)** approach: it
explores every flow that might be executed speculatively. This is impractical for indirect
branches, whose potential targets might span the whole address space.

Flowvizor adds a **contract oracle** instead: a functional simulation of the hardware branch
predictor. The oracle is consulted at every branch to decide which flow to explore speculatively,
and is then updated with the correct target. Using an oracle never hides a leak that AM would have
found, even when the oracle diverges from the hardware.

Select a contract in the configuration file:

```yaml
contract_observation_clause: ct
contract_execution_clause:
  - indirect
```

| Execution clause | Speculates on | Oracle |
|---|---|---|
| `indirect` | Indirect branches | BTB + IBP |
| `rsb` | Returns | RSB |
| `return-indirect-BTB` | Returns and indirect branches | RSB + BTB. Use with the IBP disabled (`BHI_DIS_S`) |
| `cond` | Conditional branches | BTB + CBP |
| `cond-am` | Conditional branches | None (AM). This is Revizor's original `cond` |

For the other contracts, such as `seq`, see the
[Revizor documentation](https://microsoft.github.io/side-channel-fuzzer/latest/).

## Configuration

| Option | Default | Meaning |
|---|---|---|
| `executor_mode` | `F+R` | Side channel used to collect hardware traces |
| `disable_indirect_dispatch_table` | `false` | Indirect branches read their targets from a dispatch table in every test case. Keep `false` to fuzz indirect branches |
| `perform_speculative_updates_check` | `false` | Filter violations that could be caused by a missing transient update |

**Mwait-Based Reset (MBR)** resets the hardware BPU state, so that the CPU and the oracle start
from the same state.

| Option | Default | Meaning |
|---|---|---|
| `x86_executor_enable_reset_on_start_of_round` | `false` | MBR once per fuzzing round (best trade-off, see the paper) |
| `x86_executor_enable_mwait_reset` | `false` | MBR prior to each input |
| `x86_executor_mwait_duration` | `700000` | `mwait` time, in TSC cycles |

These options describe `export_branch`; other branches may differ, see `src/config.py`. For the
options inherited from Revizor, see its
[documentation](https://microsoft.github.io/side-channel-fuzzer/latest/).

## Extending Flowvizor

### Adding an oracle

The oracles are in `src/x86/bp/predictors.py`. To add one, write a class that simulates the
predictor, with two methods:

- `predict(pc, correct_target)`: returns the predicted target, or `None` for no prediction
- `update(pc, correct_target)`: updates the oracle's state with the correct target

Keep all state inside the object: the contract saves it when speculation starts and restores it on
rollback. `IndirectBTBPredictor` is a short example. To use the oracle, add a contract that
consults it.

### Adding a contract

1. In `src/x86/x86_model.py`, add a subclass of `X86UnicornIndirectSpec` that implements:
   - `speculate_instruction`: consults the oracle for every branch.

     On a misprediction:
     - call `model.checkpoint()` with the correct target
     - increment `model.curr_nesting`
     - continue at the predicted target
   - `_checkpoint_micro_components` and `_restore_micro_components`: save and restore the oracle state
   - `reset_model` and `reset_predictors`: reset the oracle state
2. Register its name in `X86_EXECUTION_CLAUSES`, in `src/factory.py`
3. Add the name to the `contract_execution_clause` list in `_option_values`, in `src/config.py`

`X86UnicornReturnIndirectBTB` is a complete example.

## Citation

```bibtex
@inproceedings{flowvizor2027,
  title     = {Enlighten the Black-box: Fuzzing Control Flow Speculation with {$\mu$}arch Simulation},
  author    = {Ofir Shapira and Yonatan Rosen and Jakob Krebs and Mark Silberstein},
  booktitle = {Proceedings of the Microarchitecture Security Conference (uASC '27)},
  publisher = {Ruhr University Bochum},
  address   = {Amsterdam, Netherlands},
  year      = {2027}
}
```

## License

MIT, see [LICENSE](LICENSE). Flowvizor is based on Microsoft's Revizor.
