# Research papers

The three papers that SgrA* (GuardPolicy) builds on. The PDFs are not stored in this repository; follow the links.

1. Michael Fu and Chakkrit Tantithamthavorn. 2022. LineVul: A Transformer-based Line-Level Vulnerability Prediction. In Proceedings of the 19th International Conference on Mining Software Repositories (MSR '22). https://doi.org/10.1145/3524842.3528452
   Used for the source review of C/C++ functions (see `docs/linevul.md`).

2. Lukas Fruntke and Jens Krinke. 2025. Automatically Fixing Dependency Breaking Changes. Proceedings of the ACM on Software Engineering. https://doi.org/10.1145/3729366
   Open access (CC BY 4.0). Backs the agent's automatic dependency updates and the LLM repair path (see `docs/llm-repair.md`).

3. Jay Jacobs, Sasha Romanosky, Octavian Suciu, Ben Edwards and Armin Sarabi. 2023. Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights. https://arxiv.org/abs/2302.14172
   Describes EPSS, the exploit probability that the policy uses to decide how urgent a finding is (see `core/deployment.guard`).
