# VulTrigger: Multi-Agent LLM Generation of Downstream Vulnerability-Triggering Tests

This is the source code for the paper "VulTrigger: Multi-Agent LLM Generation of Downstream Vulnerability-Triggering Tests for Third-Party Libraries". Please refer to the paper for experimental details.

# Approach

![VulTrigger framework](./figs/framework.png)

# Data preprocessing

The processed dataset contains 68 vulnerability–downstream application samples, including 43 Java samples and 25 Python samples. Place the dataset under `data/`.

For details, please see `data/README.md`.

# Requirements

Python 3

JDK and Maven/Gradle for Java projects

`pip install -r requirements.txt`

An API key for the configured LLM backend

# About the experimental results in the paper

We provide the main results of each RQ. Please refer to the paper for more details.

1. RQ1 compares VulTrigger with representative baselines to evaluate its effectiveness in generating downstream vulnerability-triggering tests.

| Method | Java | Python | Overall | Success Rate |
| --- | ---: | ---: | ---: | ---: |
| TRANSFER | 21/43 | 12/25 | 33/68 | 48.53% |
| VulEUT | 29/43 | 19/25 | 48/68 | 70.59% |
| **VulTrigger** | **36/43** | **21/25** | **57/68** | **83.82%** |

![RQ1](./figs/RQ1.png)

2. RQ2 first evaluates the contribution of VulTrigger's key components and agent configurations through ablation studies.

| Variant | Confirmed | Success Rate | Absolute Drop |
| --- | ---: | ---: | ---: |
| **Full VulTrigger** | **57/68** | **83.82%** | - |
| w/o VulBridge-based Path Analysis | 44/68 | 64.71% | 19.12 pp |
| w/o Source-Preservation Reasoning | 49/68 | 72.06% | 11.76 pp |
| w/o Blackboard-based Coordination | 48/68 | 70.59% | 13.24 pp |
| w/o Debugger-guided Iterative Repair | 46/68 | 67.65% | 16.18 pp |
| w/o Prompter Agent | 21/68 | 30.88% | 52.94 pp |
| w/o Path Analysis + Blackboard Coordination | 32/68 | 47.06% | 36.76 pp |
| Single-Agent Variant | 34/68 | 50.00% | 33.82 pp |

![RQ2 components](./figs/RQ2_a.png)

It then compares different prompting strategies to measure their impact on test-generation effectiveness.

| Prompt Strategy | Confirmed | Success Rate | Drop |
| --- | ---: | ---: | ---: |
| **Full VulTrigger Prompting** | **57/68** | **83.82%** | - |
| Zero-shot Prompting | 5/68 | 7.35% | 76.47 pp |
| Few-shot Prompting | 39/68 | 57.35% | 26.47 pp |
| Template-based Prompting | 41/68 | 60.29% | 23.53 pp |
| Step-by-step Prompting | 45/68 | 66.18% | 17.65 pp |

![RQ2 prompting](./figs/RQ2_b.png)

3. RQ3 evaluates VulTrigger with different LLM backends to analyze the impact of model choice.

| LLM | Java | Python | Overall | Success Rate |
| --- | ---: | ---: | ---: | ---: |
| **GPT-5.5** | **36/43** | **21/25** | **57/68** | **83.82%** |
| GPT-4o | 34/43 | 21/25 | 55/68 | 80.88% |
| **Claude-3.5-Sonnet** | **36/43** | **21/25** | **57/68** | **83.82%** |
| DeepSeek-V3 | 28/43 | 20/25 | 48/68 | 70.59% |
| Qwen-Max | 21/43 | 19/25 | 40/68 | 58.82% |

![RQ3](./figs/RQ3.png)
