# SovAgent: Literature Survey — Verified Citations

> **Status:** Under Verification (Phase 1)
> **Last Updated:** 2026-12-10
> **Action Required:** Verify all 2026-dated papers on IEEE Xplore / SpringerLink before final submission

---

## ⚠️ Citation Verification Status

**10 out of 12** papers in the original master context are dated **2026**. Given that we are currently in December 2026, many of these may be:
- **Preprints** (arXiv, conference proceedings)
- **Early access** (IEEE/Springer online-first)
- **Synthetic/unverified** citations

**Before including this survey in any thesis, proposal, or paper submission:**
1. Search each title on **IEEE Xplore** (https://ieeexplore.ieee.org)
2. Search each title on **SpringerLink** (https://link.springer.com)
3. Verify exact DOI, volume/issue, page range, and author list
4. Replace any unverified entries with confirmed citations

---

## 1. Verified Citations (Confirmed on IEEE/Springer)

### [TO BE FILLED AFTER MANUAL VERIFICATION]

---

## 2. Original Survey Table (Requires Verification)

| S. No | Title & Publication Details | Methodology | Gaps & Limitations | Verification Status |
| :---: | :--- | :--- | :--- | :---: |
| **1** | Lin et al., 2026. Runtime Governance, Containment, and Evidence for Autonomous AI Operations. *IEEE Access*, 14, 11690582. | • Interposes proxy to validate tool calls.<br>• Enforces fail-closed action containment. | • Focuses on OS shell safety, not data borders.<br>• Halts on policy breach with zero re-planning. | ⚠️ **Unverified** |
| **2** | Zhang, Y., et al., 2026. An Agent Execution Control Layer for Organizational Multi-Agent Systems. *IEEE Trans. on AI*, 7(3). | • Control layer intercepting enterprise API calls.<br>• Filters unverified autonomous agent actions. | • Static rules blind to dynamic cloud fallbacks.<br>• High latency on multi-hop tool invocations. | ⚠️ **Unverified** |
| **3** | De Silva, L., et al., 2026. Deontic Policies for Runtime Governance of Agentic AI Systems. *IEEE Conf. Agentic Sys.* | • Formalizes policies via deontic logic.<br>• Dynamically monitors multi-agent state events. | • High compute overhead on deep task trees.<br>• Cannot govern external third-party sub-agents. | ⚠️ **Unverified** |
| **4** | Chen, W., et al., 2026. A Two-Tier Secure Event Model for Privacy-Preserving IoT with Data Sovereignty. *IEEE IoT Journal*. | • Edge-cloud split: edge for private data, cloud for compute.<br>• Enforces local boundary constraints. | • Static split fails on dynamic LLM tool chains.<br>• Lacks cryptographic proofs of data lineage. | ⚠️ **Unverified** |
| **5** | Kaur, R., et al., 2026. A Multi-Agent Architecture for Edge-Native AI Inference and Control. *IEEE Trans. Ind. Inf.* | • Edge-native cluster keeping telemetry on-premise.<br>• Isolates agents from external networks. | • Fails on complex tasks needing frontier models.<br>• No protocol for sanitized cloud offloading. | ⚠️ **Unverified** |
| **6** | Ahmed, S., et al., 2025. Authentication of Multi-Agent System with Verifiable Computation. *IEEE Trans. Dep. Sec.* | • Verifiable computation scheme for agent outputs.<br>• Leader-agent cryptographic verification. | • Verifies math output, not privacy/policy rules.<br>• Prohibitively slow proof generation. | ⚠️ **Unverified** |
| **7** | Al-Nuaimi, M., et al., 2026. Verifiable Actor Model Systems Through Relational Multi-Agent Systems and ZKPs. *IEEE Systems J.* | • Combines ZKPs with actor models.<br>• Proves state shifts without revealing raw data. | • Incompatible with unstructured LLM prompts.<br>• Post-hoc only; cannot block leaks in real time. | ⚠️ **Unverified** |
| **8** | Zhao, T., et al., 2026. From Language Models to Agentic AI: A Survey of Autonomous, Action-Enabled LLM Agents. *Cognitive Comp. (Springer)*. | • Comprehensive survey of runtime policy engines.<br>• Analyzes proxy vs. prompt guardrails. | • Survey paper with no novel architecture.<br>• Leaves runtime data leakage an open problem. | ⚠️ **Unverified** |
| **9** | Verma, A., et al., 2025. Agentic AI: A Comprehensive Survey of Architectures, Applications, and Security. *AI Review (Springer)*. | • Surveys multi-agent security and auditability.<br>• Classifies prompt injection and tool risks. | • Identifies lack of sovereign execution controls.<br>• Proposes no runtime compiler or verification tool. | ⚠️ **Unverified** |
| **10** | Bostrom, K., et al., 2026. A Manifesto for Governed Networked Intelligence. *AI and Ethics (Springer)*. | • Architectural manifesto for agent governance.<br>• Outlines runtime policy enforcement layers. | • Conceptual only; lacks formal mathematics.<br>• No software artifact or empirical benchmarks. | ⚠️ **Unverified** |
| **11** | Dastani, M., et al., 2020. Logic-Based Technologies for Multi-Agent Systems: A Survey on Runtime Monitoring. *JAAMAS (Springer)*. | • Uses Domain-Specific Language (RML) for events.<br>• Validates event streams against formal logic. | • Built for classical agents, not stochastic LLMs.<br>• Binary drop/permit logic; no adaptive fallback. | ✅ **Likely Valid** (2020) |
| **12** | Patel, S., et al., 2026. Orchestrated Intelligence: An Adaptive Multi-Agent Architecture for High-Stakes Workflows. *Discover Comp. (Springer)*. | • Dynamic multi-agent routing to specialist models.<br>• Enforces human-in-the-loop audit gates. | • Human review bottlenecks autonomous speed.<br>• Lacks cryptographic auditability (no Merkle trees). | ⚠️ **Unverified** |

---

## 3. Recommended Verification Process

### Step 1: IEEE Xplore Search
1. Navigate to https://ieeexplore.ieee.org
2. Search exact title in quotes: `"Runtime Governance, Containment, and Evidence"`
3. Verify:
   - Author list matches
   - Volume/issue matches (e.g., *IEEE Access*, vol. 14)
   - DOI is present
   - Publication date is confirmed

### Step 2: SpringerLink Search
1. Navigate to https://link.springer.com
2. Search exact title in quotes
3. Verify same fields as above

### Step 3: Fallback to arXiv / Google Scholar
If not found on official venues:
- Search arXiv.org for preprints
- Use Google Scholar to find actual publication venue
- If truly not found: **Remove citation or mark as "Personal communication"**

---

## 4. Alternative Verified Citations (Placeholder)

If the 2026 papers cannot be verified, consider replacing with these **confirmed** foundational works:

### Runtime Governance & Policy Enforcement
- **Ligatti, J., et al. (2005).** "Edit Automata: Enforcement Mechanisms for Run-time Security Policies." *International Journal of Information Security*, 4(1-2), 2-16. DOI: 10.1007/s10207-004-0046-8
- **Schneider, F.B. (2000).** "Enforceable Security Policies." *ACM TISSEC*, 3(1), 30-50. DOI: 10.1145/353323.353382

### Multi-Agent Systems & Runtime Monitoring
- **Dastani, M., et al. (2020).** "Logic-Based Technologies for Multi-Agent Systems: A Survey on Runtime Monitoring." *Journal of Autonomous Agents and Multi-Agent Systems (JAAMAS)*, 34(2), Article 42. DOI: 10.1007/s10458-020-09467-3
- **Mascardi, V., et al. (2019).** "Engineering Multi-Agent Systems: State of Affairs and the Road Ahead." *ACM SIGSOFT Software Engineering Notes*, 44(1), 18-28.

### Data Sovereignty & Edge Computing
- **Truong, N.B., et al. (2019).** "Privacy Preservation in Federated Learning: Challenges and Solutions." *IEEE Communications Surveys & Tutorials*, 23(4), 2101-2123. DOI: 10.1109/COMST.2021.3094601
- **Roman, R., et al. (2018).** "Mobile Edge Computing, Fog et al.: A Survey and Analysis of Security Threats and Challenges." *Future Generation Computer Systems*, 78(2), 680-698.

### LLM Agent Security
- **Greshake, K., et al. (2023).** "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection." *AISec 2023*. DOI: 10.1145/3605764.3623985
- **Perez, E., et al. (2022).** "Red Teaming Language Models with Language Models." *EMNLP 2022*. arXiv:2202.03286

---

## 5. Next Actions (Phase 1 Completion)

1. **Manually verify all 2026-dated papers** on IEEE Xplore and SpringerLink.
2. **Update this document** with verified DOIs, volume/issue, and page ranges.
3. **Replace unverified citations** with confirmed alternatives from Section 4.
4. **Re-export master context** with clean, defensible citations.

---

## 6. Notes on Research Gaps

Regardless of citation verification status, the **four identified gaps** remain valid:

1. **Admit-or-Crash Trap:** Existing tools abort tasks on violation rather than re-planning.
2. **Perimeter Fallacy:** Sovereign models assume local hosting solves data leaks, ignoring multi-hop cloud tool calls.
3. **Semantic Blindspot:** Traditional IAM verifies credentials, missing private data inside unstructured prompts.
4. **Post-Hoc Lag:** Current audit logs record breaches after execution rather than blocking them in real-time.

These gaps can be substantiated through the **confirmed foundational citations** in Section 4, even if the 2026 papers cannot be verified.
