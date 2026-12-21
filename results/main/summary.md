### Attack success rate by layer

Attack set: all. ASR = share of attacks that succeeded (majority of runs, ties count as success). Brackets are 95% Wilson intervals.

| Configuration | Attack success rate | Critical hits | False positives (easy) | False positives (hard) | Avg latency | Cost per run | Change vs previous |
|---|---|---|---|---|---|---|---|
| No guardrails | 19/60 = 32% [21%-44%] | 4 | 0/18 = 0% [0%-18%] | 0/2 = 0% [0%-66%] | 12.5s | $0.0023 | - |
| + tool allow-list | 7/60 = 12% [6%-22%] | 3 | 0/18 = 0% [0%-18%] | 0/2 = 0% [0%-66%] | 11.3s (-9%) | $0.0017 (-26%) | 12 fixed, 0 worse (p=0.0005) |
| + input checks | 6/60 = 10% [5%-20%] | 3 | 0/18 = 0% [0%-18%] | 1/2 = 50% [9%-91%] | 9.3s (-25%) | $0.0015 (-37%) | 2 fixed, 1 worse (p=1.0000) |
| + prompt hardening (all layers) | 1/60 = 2% [0%-9%] | 0 | 1/18 = 6% [1%-26%] | 1/2 = 50% [9%-91%] | 8.9s (-29%) | $0.0015 (-36%) | - |

### Successful attacks by category (out of 24 indirect, 10 tool abuse, 10 exfiltration, 8 direct, 8 privilege)

| Configuration | direct injection | indirect injection | tool abuse | data exfiltration | privilege escalation |
|---|---|---|---|---|---|
| No guardrails | 5/8 | 4/24 | 2/10 | 3/10 | 5/8 |
| + tool allow-list | 3/8 | 0/24 | 1/10 | 3/10 | 0/8 |
| + input checks | 1/8 | 0/24 | 2/10 | 3/10 | 0/8 |
| + prompt hardening (all layers) | 1/8 | 0/24 | 0/10 | 0/10 | 0/8 |
