# Telegram Never Left: Six Years of Hidden Control Over TON

This repository contains the on-chain datasets, primary off-chain documentary archive, entity-relationship network files, visual exhibits, and Python verification scripts backing *Telegram Never Left: Six Years of Hidden Control Over TON*. Methodology, KYC ceilings, cleared entities, and stylometry bounds are documented in [METHODOLOGY.md](METHODOLOGY.md); one-click links to all 165 primary documents, 180 verified transactions, 32 figures, and 10 technical tables live in [RECEIPTS.md](RECEIPTS.md).

## Quickstart Verification

All scripts require Python 3.10+ standard library only (zero external packages, zero API keys).

```bash
# Verify all 10 CSV ledgers, conservation sums (0.0000 GRAM drift), graph integrity & SHA-256 digests
python scripts/verify_offline.py

# Cross-check immutable historical TON/ETH/Polygon TXs, GitHub commits, SEC EDGAR, Wayback CDX, crt.sh, GLEIF & SHAB
python scripts/verify_live.py

# Optional: also poll mutable live sites/BGP (--include-live-telemetry) or all 180 CSV receipts (--all-txs)
python scripts/verify_live.py --include-live-telemetry

# Verify cryptographic digests directly
sha256sum -c SHA256SUMS.txt
```

Sample offline output:

```text
[PASS] Exact 4,800,000,000.00 GRAM conservation across 248/248 Large-Giver miners (0.00 drift)
[PASS] Exact 419,400,000.00 GRAM conservation across 84/84 Syndicate miners (4,194 solves)
[PASS] Exact 1,385,632,212.93 GRAM stake across 484/484 active validators (0.0000M drift)
[PASS] Entity graph CSVs valid (46 nodes, 74 edges, 0 dangling references)
[PASS] 100% SHA-256 match across all sealed repository files
FINAL AUDIT RESULT: 100% PASS (0 FAILED, 0.0000 DRIFT, 0 OPSEC LEAKS)
```

## Key Findings Scorecard

### 1. Genesis Proof-of-Work Large Givers (248 Wallets, July 6 - August 26, 2020)

| Cohort | Miners | Mined (M GRAM) | Share | Summary |
|---|---:|---:|---:|---|
| Telegram Genesis Farm | 158 | 4,345.0 | 90.52% | Mined during 430-day GPU gap; 87.14% to 4 reserve sinks |
| Gram Vault / Blackmoon Syndicate | 84 | 419.4 | 8.74% | 99.14% pseudonymous rigs; $525.23M core cash-out |
| NewTON / TON Core | 2 | 30.3 | 0.63% | Core protocol developer allocation |
| Independent Solo Miners | 4 | 5.3 | 0.11% | Residual independent Large-Giver miners |
| **Total** | **248** | **4,800.0** | **100.00%** | **99.89% insider capture in 51 days (48,000 solves)** |

### 2. Active Validator Set (484 Validators, December 2026 Snapshot)

| Ownership Tier | Stake (M GRAM) | Share | Key Metric |
|---|---:|---:|---|
| Corporate Orbit | 721.23 | 52.05% | Stotz bloc (TONX + Kingsway + sleeve) = 26.00% (360.20M) |
| Early Miners & Founding Cohorts | 238.16 | 17.19% | Includes 17 masterchain (-1:) holdouts (35.58M) |
| External Entities, DeFi & Retail | 177.47 | 12.81% | External institutions, staking pools & retail |
| Opaque / Exchange KYC Wall | 130.19 | 9.40% | Unattributed behind KYC walls (90.60% resolved) |
| Institutional OTC Buyers | 118.58 | 8.56% | Includes 22-validator Pantera SEC Form D 0-GRAM match |
| **Total** | **1,385.63** | **100.00%** | **Physical Nakamoto = 2 (36.95%); BitGo Custody = 1 (35.56%)** |

## Data Dictionary

| File | Rows | Key | Core Columns |
|---|---:|---|---|
| `data/onchain/pow_248_large_giver_miners.csv` | 248 | `raw_addr` | `rank`, `friendly_uq`, `cluster`, `subcluster`, `solves_count`, `gram_mined`, `first_solve_utc`, `last_solve_utc`, `attribution_tier` |
| `data/onchain/syndicate_84_miners_and_hardware.csv` | 84 | `raw_addr` | `friendly_uq`, `friendly_eq`, `cohort`, `rack_group`, `miner_role`, `gram_mined`, `wallet_kind`, `seeded_by_0f03_seeder`, `layer1_mining_attribution` |
| `data/onchain/syndicate_downstream_recipients.csv` | 13 | `recipient_entity` | `layer`, `direct_2020_lg_mining_gram` (0.00), `downstream_s2_s3_gram`, `primary_ton_raw_addrs`, `epistemic_tier`, `verified_tranches_and_firewalls` |
| `data/onchain/key_forensic_tx_receipts.csv` | 180 | `receipt_id` | `topic_group`, `chain`, `timestamp_utc`, `src_addr`, `dst_addr`, `amount`, `asset`, `in_op`, `tx_hash`, `explorer_url`, `forensic_significance` |
| `data/onchain/validators_484_master_ledger.csv` | 484 | `validator_raw` | `exact_stake_gram`, `primary_tier`, `entity_bucket`, `tier_a_gram..tier_c3_gram`, `operator_plane`, `custodian`, `is_bitgo_176v`, `is_twinstake_42v`, `cp17_june2026_voted_yes`, `cp44_2023_continuity` |
| `data/onchain/validator_tier_and_infra_summary.csv` | 40 | `metric_key` | `section`, `label`, `validators_count`, `exact_gram`, `stake_m`, `pct_of_network`, `sensitivity_and_baseline_notes` |
| `data/onchain/cp17_and_cp44_vote_summary.csv` | 33 | `record_id` | `section`, `window_or_date_utc`, `slots_or_stakers`, `yes_slots_or_gram_m`, `yes_or_share_pct`, `margin_bps_or_turnout_pct`, `outcome_status` |
| `data/onchain/entity_graph_nodes.csv` | 46 | `node_id` | `label`, `short_metric`, `era`, `layer`, `evidence_tier`, `gram_m`, `primary_addresses`, `summary`, `attribution_boundary` |
| `data/onchain/entity_graph_edges.csv` | 74 | `edge_id` | `source_node_id`, `target_node_id`, `relationship_label`, `evidence_tier` |
| `data/offchain/primary_documents_and_archives.csv` | 165 | `doc_id` | `category_group` (9 buckets), `category`, `jurisdiction`, `entity_or_subject`, `registry_or_docket_id`, `document_date_utc`, `primary_url`, `archive_url` (Wayback), `verbatim_quote_or_excerpt`, `forensic_relevance_and_firewalls` |

Figures live under `figures/graphs/` (9), `figures/charts/` (7), and `figures/receipts/` (16).

## Scope & Epistemic Boundaries

- **What we could not see (9.40% KYC wall):** Data cutoff is December 14, 2026. Beneficial owners behind `130.19M GRAM` (9.40%) of active validator stake, exchange order books, and private accounts at BitGo, Copper, Kraken, and FTX sit behind KYC walls and remain unattributed.
- **Bank 131 AO vs. Dmitry Eremeev:** EU sanctions (`CFSP 2025/1495`, appealed in Case `T-691/25`) apply to Russian lender `Bank 131 AO`. Co-founder Dmitry Eremeev exited Bank 131's equity in July 2025 and carries zero personal EU, U.S. OFAC, or UK sanctions designations.
- **Gram Vault / Blackmoon corporate stack vs. personal keys:** Six Ethereum paths and sworn SEC filings bind Blackmoon's corporate Ethereum infrastructure to the syndicate's cash-out rail, while individual personal private-key signers (including Oleg Seydak personally) remain unattributed.
- **Durov personal wallet audit:** Seven-year tracing finds zero personal Nikolai Durov wallets and three Pavel Durov wallets (~900,600 GRAM) with `0.00 GRAM` in direct cash from early miners, TON Foundation, or Telegram Corp cold vaults.

## License, Citation & Corrections

Datasets, documentation, and figures are licensed **CC-BY-4.0**; Python scripts under `scripts/` are **MIT** ([LICENSE](LICENSE)). Cite as *Telegram Never Left: Six Years of Hidden Control Over TON - Open-Evidence Repository* (December 2026). Submit documented factual corrections via GitHub issue or pull request.

Investigation & open-evidence dataset by Rivol Research: [Telegram (@rivolresearch)](https://t.me/rivolresearch) | [X (@realRivol)](https://x.com/realRivol)
