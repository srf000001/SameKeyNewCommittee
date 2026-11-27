# Same Key, New Committee

This artifact implements verifiable share migration for a threshold-decryption committee. During a handoff, a trusted coordinator selects a common set of contributors and activates the new epoch. The incoming committee can then decrypt records encrypted before the handoff using the same group public key. The comparison protocol generates a fresh group key, updates synthetic endpoints and rewraps historical data-encryption keys.

## Quick start

Use Python 3.10 or newer with TLS 1.3 support. Run these commands from the repository root in a Python environment of your choice.

```sh
python -m pip install pyblst==0.3.15 pycryptodome cryptography
python -B src/review.py smoke
```

The smoke test replaces one member of a four-node committee with threshold two. It passes when the group public key stays the same, the incoming member helps decrypt a historical record, and a single partial decryption is rejected. The final JSON line gives the outcome of each check. The runner allocates loopback ports and creates a temporary certificate authority, role certificates and private share stores for each invocation.

## Paper-to-code map

| Question | Implementation |
| --- | --- |
| How does the incoming committee keep the group key? | `src/experiment.py` selects contributors and activates the epoch. `src/node.py` verifies commitments and combines shares. |
| How is a historical record decrypted? | `src/crypto_core.py` verifies partial-decryption proofs, combines distinct shares and opens the encrypted key envelope. |
| Who can issue a request? | `src/transport.py` binds each connection to a certificate role. `src/node.py` checks the role and epoch before serving a request. |
| What does key rotation cost? | `src/costs.py` runs the two schemes against the same workload sizes. `src/formal.py` schedules matched pairs and measures handoffs and service continuity. |
| How are measurements aggregated? | `analysis/summarize.py` pairs trials and computes statistics. `analysis/figure3.py` draws the two business-readiness panels from paired observations. |

## Reviewer workloads

```sh
python -B src/review.py chain
python -B src/review.py checks
python -B src/review.py continuity
python -B src/review.py cost --devices 10 --records 3 --repeats 2 --output cost-run
python -B src/review.py schedule
```

| Command | What to inspect |
| --- | --- |
| `chain` | Five handoffs over committee sizes 7 → 7 → 10 → 7 → 7 → 7. Each new committee must decrypt the original records. |
| `checks` | Commitment, sender and epoch checks reject invalid inputs. The previously active committee continues serving after an aborted migration. |
| `continuity` | Requests arrive at 10 Hz across a handoff. The output distinguishes first-attempt failures from eventual successes. |
| `cost` | Each matched pair runs both schemes. With the example workload, fresh-key rotation updates 10 endpoints and rewraps 3 envelopes. Same-key migration performs zero of each. Both schemes verify all 3 records. |
| `schedule` | Prints the five planned block sizes, totaling 690 measurement units including 220 matched cost pairs. This command inspects the schedule. |

`--output` accepts a new directory. By default, the local runner keeps observations in its temporary working directory and removes it on exit. When saving a cost run, `results.json` contains the per-trial measurements and `outcome.json` records completion.

## Timing and analysis

`protocol_to_pending_s` ends when the new committee's shares are ready. `business_ready_s` also covers endpoint rollout, envelope migration and activation. If historical records exist, it includes the first successful decryption by the incoming committee. The remaining records are checked after the timed interval.

```sh
python -m pip install numpy matplotlib
python -B analysis/summarize.py cost-run --output cost-stats
```

The summarizer checks that both schemes ran in adjacent trials for each repeat. It writes medians, P95s, percentile bootstrap intervals for medians, and fresh-minus-same differences within matched pairs. For a multi-profile campaign, pass its completed block directories together. The Figure 3 command uses `paired_cost_raw.csv` from such a campaign and requires 20 matched pairs at each of the seven plotted LAN and WAN workload sizes.

```sh
python -B analysis/figure3.py campaign-stats/paired_cost_raw.csv figure3.pdf
```

## Execution environment

The reviewer commands run each node as a separate process over loopback with mutual TLS, so local timings reflect the reviewer machine rather than a multi-host deployment. BLS12-381 group operations use `pyblst`. Workload ordering and bootstrap resampling use a fixed public seed (`42`), while cryptographic scalars are drawn from operating-system randomness.

For a multi-host deployment, `src/node.py` starts a node and `src/formal.py` runs a measurement block. Both accept an operator-supplied runtime configuration through `--config`. Nodes read `identity`, `peers`, `state_dir`, and `tls_dir`; the controller reads `peers` and `tls_dir`. The peer map associates listening roles with host and port pairs and includes the requesting role `CONTROL`. Leaf certificates use the common name `committee-<role>`. The network profile selects the workload while the deployment supplies link conditions; for a partition trial, the controller waits for `start.flag` in that trial's directory after its baseline measurement and verifies that the interruption overlaps the timed handoff.
