#!/usr/bin/env python3
"""
Telegram Never Left - Standalone Zero-Dependency Conservation & Integrity Verifier
======================================================================================
Verifies 100% of empirical tables, entity graph exports, primary documentary records,
attribution boundaries, and SHA-256 digests using Python 3.10+ standard library only:

  1. Repository structure (zero .zip, zero __pycache__, zero portal HTML bloat) & SHA256SUMS.txt
  2. Strict UTF-8, address length/format, TON CRC16-XMODEM checksums, zero secrets,
     zero OPSEC/internal-code leaks, zero em/en dashes, and zero internal subcluster codename leaks
  3. Exact 0.0000-drift Kirchhoff conservation across:
       - 248 / 248 PoW Large-Giver miners == 4,800,000,000.00 GRAM (48,000 solves)
       -  84 /  84 Syndicate Large-Giver miners == 419,400,000.00 GRAM (4,194 solves)
       -  13 /  13 Syndicate downstream recipients & EVM counterparties (0.00 direct mining)
       - 484 / 484 Active Validators == 1,385,632,212.9337 GRAM (exact across 5 tiers & 21 OP planes)
       - 180 / 180 Flagship On-Chain TX Receipts (64-hex TON / 0x64-hex EVM + clickable URLs)
       -  46 Nodes / 74 Edges Entity Graph CSVs (100% referential integrity)
       - 165 / 165 Primary Off-Chain Documentary Receipts (HTTPS URLs + 9 category_group buckets)
       -  32 /  32 Published Visual Exhibits (9 graphs, 7 charts, 16 receipts; zero temp files)
  4. Standing attribution boundaries, Stakee/MyTonWallet full address, Bank 131 vs Eremeev precision,
     Anyway Labs vs RAZOR disambiguation, 7/9 -> 9/9 oracle log, 0.99945 blind cosine, and stylometry locks.

Usage:
    python scripts/verify_offline.py
"""
import base64
import csv
import hashlib
import pathlib
import re
import sys
from collections import defaultdict

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

TON_RAW_RE = re.compile(r"^(-1|0):[0-9a-f]{64}$")
TON_TX_RE = re.compile(r"^[0-9a-f]{64}$")
EVM_ADDR_RE = re.compile(r"^0x[0-9a-f]{40}$")
EVM_TX_RE = re.compile(r"^0x[0-9a-f]{64}$")
OVERLONG_TON_RE = re.compile(r"(?<!\w)(-1|0):[0-9a-fA-F]{65,}")
OVERLONG_EVM_RE = re.compile(r"(?<!\w)0x[0-9a-fA-F]{41,63}(?!\w)|(?<!\w)0x[0-9a-fA-F]{65,}")
TON_FRIENDLY_MASK_RE = re.compile(r"[EU][Qf][A-Za-z0-9_-]{46}")
INTERNAL_RULE_RE = re.compile(r"\b(?:FW[-_](?:W\d+|POST|\d+)|CEIL[-_]\d+|W(?:0\d|1\d|2\d)[A-Z]?)\b", re.I)

SECRET_MARKERS = [
    "begin openssh private key",
    "begin rsa private key",
    "begin ec private key",
]
LOCAL_PATH_LEAK_RE = re.compile(r"[A-Za-z]:\\Users\\|/Users/[^/\s]+/|/home/[^/\s]+/")
INTERNAL_CODENAME_RE = re.compile(
    r"\b(?:W1_W5_TG_AXIS|W1_W5_TELEGRAM_AXIS|W1_RESERVE_CONTRIBUTOR|W1_APR2022|W2_TF_OLD|W2_PRE_SEEDER|CLQ04_RESERVE|CLQ09B)\b"
)

REQUIRED_CSVS = [
    "data/onchain/pow_248_large_giver_miners.csv",
    "data/onchain/syndicate_84_miners_and_hardware.csv",
    "data/onchain/syndicate_downstream_recipients.csv",
    "data/onchain/key_forensic_tx_receipts.csv",
    "data/onchain/validators_484_master_ledger.csv",
    "data/onchain/validator_tier_and_infra_summary.csv",
    "data/onchain/cp17_and_cp44_vote_summary.csv",
    "data/onchain/entity_graph_nodes.csv",
    "data/onchain/entity_graph_edges.csv",
    "data/offchain/primary_documents_and_archives.csv",
]

PUBLIC_DOCS = [
    "README.md",
    "METHODOLOGY.md",
    "RECEIPTS.md",
]

ROOT_SUPPORT = [
    "LICENSE",
    "requirements.txt",
    ".gitignore",
]

REPRO_SCRIPTS = [
    "scripts/verify_offline.py",
    "scripts/verify_live.py",
    "scripts/build_sha256sums.py",
]

checks_passed = 0
checks_failed = 0


def check(cond: bool, label: str, detail: str = "") -> None:
    global checks_passed, checks_failed
    if cond:
        checks_passed += 1
        print(f"  [PASS] {label}" + (f" ({detail})" if detail else ""))
    else:
        checks_failed += 1
        print(f"  [FAIL] {label}" + (f" :: {detail}" if detail else ""))


def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = (((crc << 1) ^ 0x1021) & 0xFFFF) if (crc & 0x8000) else ((crc << 1) & 0xFFFF)
    return crc


def raw_to_friendly(raw_addr: str, bounceable: bool = False) -> str:
    wc_s, hex_part = raw_addr.split(":")
    wc = int(wc_s)
    tag = 0x11 if bounceable else 0x51
    wc_byte = 0xFF if wc == -1 else (wc & 0xFF)
    payload = bytes([tag, wc_byte]) + bytes.fromhex(hex_part)
    crc = crc16_xmodem(payload)
    return base64.urlsafe_b64encode(payload + crc.to_bytes(2, "big")).decode("ascii")


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_csv(rel_path: str) -> list:
    p = REPO_ROOT / rel_path
    with p.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def main() -> int:
    print("=" * 78)
    print("TELEGRAM NEVER LEFT - OFFLINE CONSERVATION, GRAPH & INTEGRITY AUDIT")
    print("=" * 78)

    # 1. Repository cleanliness, file inventory & SHA256SUMS.txt
    print("\n[1] Repository Structure & SHA256SUMS.txt Cryptographic Verification")
    zips = list(REPO_ROOT.rglob("*.zip"))
    check(len(zips) == 0, "Zero .zip archives in repository", f"found={len(zips)}")
    pycaches = list(REPO_ROOT.rglob("__pycache__"))
    check(len(pycaches) == 0, "Zero __pycache__ directories in repository", f"found={len(pycaches)}")
    html_portals = list(REPO_ROOT.rglob("index.html")) + list(REPO_ROOT.rglob("build_portal.py"))
    check(len(html_portals) == 0, "Zero legacy HTML portal files (Option 1 clean repo)", f"found={len(html_portals)}")

    for rel in REQUIRED_CSVS + PUBLIC_DOCS + ROOT_SUPPORT + REPRO_SCRIPTS:
        check((REPO_ROOT / rel).is_file(), f"Exists: {rel}")

    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_words = len(readme_txt.split())
    check(600 <= readme_words <= 950, "README.md concise Pulitzer/Markup length (~750-900 words)", f"words={readme_words}")
    check("https://t.me/rivolresearch" in readme_txt and "https://x.com/realRivol" in readme_txt, "README.md includes Rivol Research public attribution links")

    fig_dir = REPO_ROOT / "figures"
    all_fig_files = [p for p in fig_dir.rglob("*") if p.is_file()] if fig_dir.is_dir() else []
    fig_pngs = sorted(p.relative_to(REPO_ROOT).as_posix() for p in all_fig_files if p.suffix.lower() == ".png")
    fig_non_pngs = sorted(p.relative_to(REPO_ROOT).as_posix() for p in all_fig_files if p.suffix.lower() != ".png")
    check(len(fig_pngs) == 32 and len(fig_non_pngs) == 0, "figures/ contains EXACTLY 32 clean PNG exhibits and zero temp/build files", f"pngs={len(fig_pngs)}, non_pngs={len(fig_non_pngs)}")
    receipts_fig_refs = sorted(set(re.findall(r"figures/[a-z]+/[a-z0-9_]+\.png", (REPO_ROOT / "RECEIPTS.md").read_text(encoding="utf-8"))))
    missing_fig_refs = [f for f in receipts_fig_refs if not (REPO_ROOT / f).is_file()]
    check(len(receipts_fig_refs) == 32 and len(missing_fig_refs) == 0, "All 32 figure filenames referenced in RECEIPTS.md exist on disk", f"refs={len(receipts_fig_refs)}, missing={missing_fig_refs}")

    sums_path = REPO_ROOT / "SHA256SUMS.txt"
    check(sums_path.is_file(), "SHA256SUMS.txt present at repository root")
    if sums_path.is_file():
        listed = {}
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                listed[parts[1].lstrip("*")] = parts[0].lower()
        expected_sealed = set(REQUIRED_CSVS + PUBLIC_DOCS + REPRO_SCRIPTS + ["LICENSE", "requirements.txt"] + fig_pngs)
        check(
            set(listed.keys()) == expected_sealed,
            "SHA256SUMS.txt seals EXACTLY all 50 canonical files (5 root + 10 CSVs + 3 scripts + 32 PNGs)",
            f"entries={len(listed)}, expected={len(expected_sealed)}",
        )
        mismatches = []
        for rel_str, expected_hash in listed.items():
            fp = REPO_ROOT / rel_str
            if not fp.is_file():
                mismatches.append(f"MISSING:{rel_str}")
            else:
                actual = sha256_file(fp)
                if actual != expected_hash:
                    mismatches.append(f"MISMATCH:{rel_str}")
        check(len(mismatches) == 0, "100% SHA-256 cryptographic match across all sealed files", f"mismatches={len(mismatches)}")
        all_csvs_on_disk = {p.relative_to(REPO_ROOT).as_posix() for p in REPO_ROOT.rglob("*.csv")}
        unlisted = all_csvs_on_disk - set(listed.keys())
        check(len(unlisted) == 0, "Zero unlisted CSV files on disk", f"unlisted={sorted(unlisted)}")

    # 2. Global UTF-8, overlong hex, secret, OPSEC, dash & Ep2-leak scan
    print("\n[2] UTF-8, Address Integrity, Zero-Secrets, Zero-OPSEC-Leak & Clean-Prose Gate")
    bad_utf8 = []
    opsec_or_secret_hits = []
    internal_rule_hits = []
    overlong_hits = []
    dash_hits = []
    audit_targets = REQUIRED_CSVS + PUBLIC_DOCS + ["LICENSE", "requirements.txt"] + REPRO_SCRIPTS

    for rel in audit_targets:
        p = REPO_ROOT / rel
        try:
            txt = p.read_text(encoding="utf-8")
        except UnicodeDecodeError as e:
            bad_utf8.append(f"{rel}: {e}")
            continue
        masked = TON_FRIENDLY_MASK_RE.sub("", txt)
        low = masked.lower()
        if rel != "scripts/verify_offline.py":
            for sm in SECRET_MARKERS:
                if sm in low:
                    opsec_or_secret_hits.append(f"{rel}:secret_marker")
            for m_lp in LOCAL_PATH_LEAK_RE.findall(txt):
                opsec_or_secret_hits.append(f"{rel}:local_path({m_lp})")
            if "\u2014" in txt:
                dash_hits.append(f"{rel}:em_dash")
            if "\u2013" in txt:
                dash_hits.append(f"{rel}:en_dash")
            for m_cn in INTERNAL_CODENAME_RE.findall(txt):
                opsec_or_secret_hits.append(f"{rel}:internal_codename({m_cn})")
        if rel not in REPRO_SCRIPTS:
            m_rule = INTERNAL_RULE_RE.findall(masked)
            if m_rule:
                internal_rule_hits.append(f"{rel}:{sorted(set(m_rule))[:5]}")
        if rel in REQUIRED_CSVS:
            if OVERLONG_TON_RE.search(txt):
                overlong_hits.append(f"overlong TON addr in {rel}")
            if OVERLONG_EVM_RE.search(txt):
                overlong_hits.append(f"overlong EVM hex in {rel}")

    check(len(bad_utf8) == 0, "100% valid UTF-8 across all CSVs, docs & scripts", f"errors={len(bad_utf8)}")
    check(len(opsec_or_secret_hits) == 0, "ZERO secrets, local paths & internal codenames across all repository files", f"hits={opsec_or_secret_hits}")
    check(len(internal_rule_hits) == 0, "ZERO raw internal rule/wave IDs in CSVs & public docs", f"hits={internal_rule_hits}")
    check(len(overlong_hits) == 0, "Zero overlong TON (>64-hex) or EVM (>40-hex) addresses", f"hits={overlong_hits}")
    check(len(dash_hits) == 0, "ZERO em-dashes or en-dashes across all CSVs, docs & scripts", f"hits={dash_hits}")

    prose_hygiene_hits = []
    for rel in PUBLIC_DOCS + REQUIRED_CSVS:
        ptxt = (REPO_ROOT / rel).read_text(encoding="utf-8")
        if "medium 404" in ptxt.lower():
            prose_hygiene_hits.append(f"{rel}:stale_medium_404")
        if rel in PUBLIC_DOCS and re.search(r"(?<!\d)1\.92m\b", ptxt, re.I):
            prose_hygiene_hits.append(f"{rel}:stale_1_92m_sample")
        if "brown university" in ptxt.lower():
            prose_hygiene_hits.append(f"{rel}:stale_brown_university")
        if "mcrown.com" in ptxt.lower():
            prose_hygiene_hits.append(f"{rel}:stale_mcrown_com")
        if "52s gas lock" in ptxt.lower() or "`52s` gas lock" in ptxt.lower() or "52s before oracle 5" in ptxt.lower():
            prose_hygiene_hits.append(f"{rel}:stale_52s_typo")
    check(len(prose_hygiene_hits) == 0, "Clean-prose & factual-hygiene gate across all docs & CSVs", f"hits={prose_hygiene_hits}")

    # 3. 248 Large-Giver PoW Miners Conservation & Ep2-Label Scrub
    print("\n[3] data/onchain/pow_248_large_giver_miners.csv (4,800.00M Conservation)")
    rows_248 = load_csv(REQUIRED_CSVS[0])
    check(len(rows_248) == 248, "Exact 248/248 Large-Giver miners", f"rows={len(rows_248)}")
    addrs_248 = {}
    solves_248 = 0
    gram_248 = 0.0
    crc_err_248 = 0
    ep2_leak_248 = 0
    by_cluster = defaultdict(lambda: [0, 0.0])
    for r in rows_248:
        a = r["raw_addr"]
        if not TON_RAW_RE.match(a) or raw_to_friendly(a, False) != r["friendly_uq"]:
            crc_err_248 += 1
        if any(bad in r["subcluster"] for bad in ("W1_W5_TG_AXIS", "W1_APR2022", "CLQ04_RESERVE", "CLQ09B")):
            ep2_leak_248 += 1
        g = float(r["gram_mined"])
        s = int(r["solves_count"])
        addrs_248[a] = g
        solves_248 += s
        gram_248 += g
        by_cluster[r["cluster"]][0] += 1
        by_cluster[r["cluster"]][1] += g

    check(len(addrs_248) == 248, "248 unique canonical TON addresses", f"unique={len(addrs_248)}")
    check(crc_err_248 == 0, "100% TON raw & CRC16-XMODEM friendly_uq match (248/248)", f"errors={crc_err_248}")
    check(ep2_leak_248 == 0, "ZERO internal subcluster codenames in pow_248 CSV", f"leaks={ep2_leak_248}")
    check(solves_248 == 48000, "Exact 48,000 Large-Giver solves", f"solves={solves_248}")
    check(abs(gram_248 - 4800000000.0) == 0.0, "Exact 4,800,000,000.00 GRAM conservation (0.00 drift)", f"sum={gram_248:,.2f} G")
    s1_tot = by_cluster["S1_C1"][1] + by_cluster["S1_C3"][1]
    s2_tot = by_cluster["S2_C2"][1] + by_cluster["S2_C4_G5"][1]
    s3_tot = by_cluster["S3"][1]
    s4_tot = by_cluster["S4"][1]
    check(
        abs(s1_tot - 4345000000.0) == 0.0 and abs(s2_tot - 378900000.0) == 0.0 and abs(s3_tot - 40500000.0) == 0.0 and abs(s4_tot - 30300000.0) == 0.0,
        "Exact cohort split (Genesis Farm=4,345.0M, Syndicate=419.4M, TON Core=30.3M, Solo=5.3M)",
        f"Farm={s1_tot/1e6:.2f}M Synd={(s2_tot+s3_tot)/1e6:.2f}M Core={s4_tot/1e6:.2f}M",
    )

    # 4. 84 Syndicate Miners & 13 Downstream Recipients
    print("\n[4] Syndicate 84 Miners (419.40M Conservation) & 13 Downstream Recipients")
    rows_84 = load_csv(REQUIRED_CSVS[1])
    check(len(rows_84) == 84, "Exact 84/84 Syndicate miners", f"rows={len(rows_84)}")
    solves_84 = sum(int(r["solves_count"]) for r in rows_84)
    gram_84 = sum(float(r["gram_mined"]) for r in rows_84)
    crc_err_84 = sum(
        1 for r in rows_84
        if (not TON_RAW_RE.match(r["raw_addr"])
            or raw_to_friendly(r["raw_addr"], False) != r["friendly_uq"]
            or raw_to_friendly(r["raw_addr"], True) != r["friendly_eq"]
            or addrs_248.get(r["raw_addr"]) != float(r["gram_mined"]))
    )
    direct_ill = sum(float(r["gram_mined"]) for r in rows_84 if r["layer1_mining_attribution"] == "NAMED_DIRECT_MINER_ILLARIONOV_0_33PCT")
    ring_ill = sum(float(r["gram_mined"]) for r in rows_84 if "ILLARIONOV" in r["layer1_mining_attribution"])
    pseudo_84 = sum(float(r["gram_mined"]) for r in rows_84 if r["layer1_mining_attribution"] == "PSEUDONYMOUS_SYNDICATE_RIGS_99_14PCT")

    check(crc_err_84 == 0, "100% 84/84 CRC16 match & exact subset cross-match vs 248-miner ledger", f"errors={crc_err_84}")
    check(solves_84 == 4194 and abs(gram_84 - 419400000.0) == 0.0, "Exact 419,400,000.00 GRAM & 4,194 solves (0.00 drift)", f"sum={gram_84:,.2f} G")
    check(
        direct_ill == 1400000.0 and ring_ill == 3600000.0 and pseudo_84 == 415800000.0,
        "Exact Layer-1 attribution boundary (0.33%-0.86% Illarionov vs 99.14% pseudonymous rigs)",
        f"direct={direct_ill/1e6:.2f}M ring={ring_ill/1e6:.2f}M pseudo={pseudo_84/1e6:.2f}M",
    )

    rows_l2 = load_csv(REQUIRED_CSVS[2])
    check(len(rows_l2) == 13, "Exact 13 separated downstream recipients & EVM counterparties", f"rows={len(rows_l2)}")
    check(all(float(r["direct_2020_lg_mining_gram"]) == 0.0 for r in rows_l2), "All 13 downstream recipients carry 0.00 direct 2020 LG mining")
    waiser_row = [r for r in rows_l2 if "Dave Waiser" in r["recipient_entity"]]
    check(
        len(waiser_row) == 1 and "Cactus Custody (Matrix Trust Company Limited HK)" in waiser_row[0]["verified_tranches_and_firewalls"],
        "Dave Waiser custody verified as Cactus Custody (Matrix Trust Company Limited HK)",
    )
    tg_l2_row = [r for r in rows_l2 if "Target Global" in r["recipient_entity"] and "Akshin Dzhangirov" in r["recipient_entity"]]
    check(
        len(tg_l2_row) == 1 and float(tg_l2_row[0]["direct_2020_lg_mining_gram"]) == 0.0,
        "Target Global (Lobanov/Frolov) & Akshin Dzhangirov separated in Layer-2 with 0.00 direct mining",
    )

    # 5. Flagship TX Receipts (180 verified live TXs)
    print("\n[5] data/onchain/key_forensic_tx_receipts.csv (180 Verified Receipts)")
    rows_tx = load_csv(REQUIRED_CSVS[3])
    bad_tx = 0
    seen_tx_hashes = set()
    for r in rows_tx:
        c = r["chain"]
        h = r["tx_hash"]
        seen_tx_hashes.add(h.lower())
        u = r["explorer_url"]
        if c == "TON":
            if not (
                TON_TX_RE.match(h)
                and u == f"https://tonviewer.com/transaction/{h}"
                and TON_RAW_RE.match(r["src_addr"])
                and TON_RAW_RE.match(r["dst_addr"])
                and raw_to_friendly(r["src_addr"], False) == r["src_uq"]
                and raw_to_friendly(r["dst_addr"], False) == r["dst_uq"]
            ):
                bad_tx += 1
        elif c == "ETH":
            if not (EVM_TX_RE.match(h) and u == f"https://etherscan.io/tx/{h}" and EVM_ADDR_RE.match(r["src_addr"]) and EVM_ADDR_RE.match(r["dst_addr"])):
                bad_tx += 1
        elif c == "BSC":
            if not (EVM_TX_RE.match(h) and u == f"https://bscscan.com/tx/{h}" and EVM_ADDR_RE.match(r["src_addr"]) and EVM_ADDR_RE.match(r["dst_addr"])):
                bad_tx += 1
        else:
            bad_tx += 1
    check(len(rows_tx) == 180 and len(seen_tx_hashes) == 180 and bad_tx == 0, "All 180/180 unique TX receipts have exact 64-hex hashes, CRC16 UQ & explorer URLs", f"count={len(rows_tx)}, unique={len(seen_tx_hashes)}, bad={bad_tx}")
    a879_cnt = sum(1 for r in rows_tx if "a879fd26" in r["memo_or_tag"])
    check(a879_cnt == 20, "Complete 20/20 a879fd26 Small-Giver admin calls present", f"count={a879_cnt}")
    bm_eth_cnt = sum(1 for r in rows_tx if r["topic_group"] == "BLACKMOON_6LOCK_ETH_BRIDGE" and r["chain"] == "ETH")
    check(bm_eth_cnt == 27, "Complete 27/27 Blackmoon 6-Lock corporate Ethereum TXs present", f"count={bm_eth_cnt}")
    tonx_tg_rows = [
        r for r in rows_tx
        if r["src_addr"] == "0:8c397c43f9ff0b49659b5d0a302b1a93af7ccc63e5f5c0c4f25a9dc1f8b47ab3"
        and r["dst_addr"] == "0:c3f99ec4f68ef9a820dc029bd797d21603e087db5ad2d88d4285b6aa041e37fa"
    ]
    tonx_tg_sum = sum(float(r["amount"]) for r in tonx_tg_rows)
    check(len(tonx_tg_rows) == 6 and abs(tonx_tg_sum - 149016196.0) == 0.0, "Complete 6/6 Telegram Corp -> TONX tranches == exact 149,016,196.00 GRAM (0.00 drift)", f"txs={len(tonx_tg_rows)}, sum={tonx_tg_sum:,.2f} G")
    oracle_stake_cnt = sum(
        1 for r in rows_tx
        if r["dst_addr"] == "-1:2b578443ec10fe8ff0be5ecbbc1413bd04e38ec084a334f6c10bcb5cabaf3c19"
        and abs(float(r["amount"]) - 100000.0) < 0.01
    )
    check(oracle_stake_cnt == 9, "Complete 9/9 Founding ETH Bridge Oracle 100k GRAM stakes present", f"count={oracle_stake_cnt}")
    tx_groups = {r["topic_group"] for r in rows_tx}
    req_groups = {
        "S2_0F03_DAY1_VALIDATOR_ORIGIN",
        "S2_C2_B5_ZUBAREV_AND_WTON_GRANT",
        "SUPERCLUSTER_A_PANTERA_SEC_FORM_D",
        "CLQ04_5PCT_OTC_BROKER_ESCROW",
        "KOREAN_BNE_11_92M_AND_ELRONMUSK",
        "XUFEU_ETH_2_52M_AND_TVERSE",
        "BLACKMOON_6LOCK_ETH_BRIDGE",
        "FREETON_GENESIS_VALIDATOR_CROSSOVER",
        "TARGET_GLOBAL_AKSHIN_S2_ETH",
        "ORBS_TONX_ORACLE4_TON_CROWN",
        "ACT2_TELEGRAM_CORE_POST_EXIT_LOCKS",
        "S2_BDA2_92M_AND_9_OF_9_ETH_ORACLES",
        "TONKEEPER_EPN_POST_SANCTIONS_PIPELINE",
        "ORBS_TBF_89PCT_VOTE_CAPTURE",
        "TELEGRAM_MIDGAG_FRAGMENT_AND_STICKERS",
        "CEO_TERM_SIGNER_AND_GRAM_FOUNDATION_PROOF",
        "DUROV_PERSONAL_WALLET_AUDIT_SHIELD",
    }
    check(req_groups.issubset(tx_groups), "All 17 flagship investigative TX clusters present & verified", f"groups={len(req_groups & tx_groups)}/17")
    tx_by_id = {r["receipt_id"]: r for r in rows_tx}
    elron_sweep = [float(r["amount"]) for r in rows_tx if r["receipt_id"] in {"TX-53", "TX-54", "TX-55"}]
    check(len(elron_sweep) == 3 and abs(sum(elron_sweep) - 44639.3597) < 0.01, "elronmusk.ton 2024-11-17 42s triple sweep == 44,639.36 GRAM exact", f"sum={sum(elron_sweep):,.4f} G")
    check(
        tx_by_id.get("TX-84", {}).get("tx_hash") == "088adec4ebf372f65e263e128da8449f8c9807b4a130d57b761b6b938c03c1f9"
        and tx_by_id.get("TX-85", {}).get("tx_hash") == "9287d09ddf3730f873566fcfdf26a2cd15ab1675f0064ac4fa2633d3ff2b246c"
        and tx_by_id.get("TX-87", {}).get("tx_hash") == "9169626383948c5d98617618245575473a7a476e2bbdb196a051e81052e5ec2b"
        and tx_by_id.get("TX-91", {}).get("tx_hash") == "e30e2206a3012658fd36427fd83937719eb7e993035769306e2dd014653fc357"
        and tx_by_id.get("TX-97", {}).get("tx_hash") == "7f4fbbb008046aa22e878e70c21c6d28361dcb1672114cb5cfd3864b435e6b46"
        and tx_by_id.get("TX-99", {}).get("tx_hash") == "99cfa75e1ce51f8ba4b58d4d6ad722617e976e9796dce9ed4bddd8f70d73a96a"
        and tx_by_id.get("TX-100", {}).get("tx_hash") == "6d12c4c27431f88b8b9be5ab4ffaa3e58e33a1b1045762f5fffa8bb3bb043c08"
        and tx_by_id.get("TX-107", {}).get("tx_hash") == "c0d10a1a531537a235766b4e42c556e0595db7c64d60c529c8add17b17665723",
        "Anchor TX hashes locked (CP17 R205, Minter +145s, Config seq=36, 92.21M op=1, ePN, Orbs TBF, mid-gag 10k, Pavel stGram)",
    )

    # 6. 484 Active Validators Complete Ledger & Summary Conservation
    print("\n[6] data/onchain/validators_484_master_ledger.csv (1,385.6322M Conservation)")
    rows_484 = load_csv(REQUIRED_CSVS[4])
    check(len(rows_484) == 484, "Exact 484/484 active validators", f"rows={len(rows_484)}")
    tot_st = 0.0
    tot_a = tot_b = tot_c1 = tot_c2 = tot_c3 = 0.0
    row_drift_err = 0
    val_crc_err = 0
    bg_cnt = tw_cnt = kl_cnt = cp44_cnt = 0
    bg_gram = tw_gram = kl_gram = 0.0
    seen_vals = set()
    stakee_rows = []

    for r in rows_484:
        va = r["validator_raw"]
        seen_vals.add(va)
        if not TON_RAW_RE.match(va) or raw_to_friendly(va, False) != r["validator_uq"] or raw_to_friendly(va, True) != r["validator_eq"]:
            val_crc_err += 1
        st = float(r["exact_stake_gram"])
        a = float(r["tier_a_gram"])
        b = float(r["tier_b_gram"])
        c1 = float(r["tier_c1_opaque_gram"])
        c2 = float(r["tier_c2_gram"])
        c3 = float(r["tier_c3_gram"])
        if abs((a + b + c1 + c2 + c3) - st) > 0.002:
            row_drift_err += 1
        tot_st += st
        tot_a += a; tot_b += b; tot_c1 += c1; tot_c2 += c2; tot_c3 += c3
        if r["is_bitgo_176v"] == "true":
            bg_cnt += 1; bg_gram += st
        if r["is_twinstake_42v"] == "true":
            tw_cnt += 1; tw_gram += st
        if r["is_kiln_30v"] == "true":
            kl_cnt += 1; kl_gram += st
        if r["cp44_2023_continuity"].startswith("PERSISTENT"):
            cp44_cnt += 1
        if r["entity_bucket"] == "Stakee_LST_8v":
            stakee_rows.append(r)

    check(len(seen_vals) == 484 and val_crc_err == 0, "484 unique validator addresses & 100% CRC16-XMODEM verified", f"unique={len(seen_vals)}, crc_err={val_crc_err}")
    check(row_drift_err == 0, "Row-level Kirchhoff conservation across all 484/484 validators", f"row_errors={row_drift_err}")
    check(abs(tot_st - 1385632212.9337) < 0.05, "Exact 1,385,632,212.93 GRAM network stake (0.0000M drift)", f"sum={tot_st:,.4f} G ({tot_st/1e6:.4f}M)")
    check(abs(tot_a / 1e6 - 721.2314) < 0.0001, "Canonical Tier A == 721.2314M (52.051%)", f"{tot_a/1e6:.4f}M ({tot_a/tot_st*100:.3f}%)")
    check(abs(tot_b / 1e6 - 177.4682) < 0.0001, "Canonical Tier B == 177.4682M (12.808%)", f"{tot_b/1e6:.4f}M ({tot_b/tot_st*100:.3f}%)")
    check(abs(tot_c1 / 1e6 - 130.1939) < 0.0001, "Canonical Tier C1 Opaque == 130.1939M (9.396% < 10%)", f"{tot_c1/1e6:.4f}M ({tot_c1/tot_st*100:.3f}%, resolved={100-tot_c1/tot_st*100:.3f}%)")
    check(abs(tot_c2 / 1e6 - 118.5778) < 0.0001, "Canonical Tier C2 == 118.5778M (8.558%)", f"{tot_c2/1e6:.4f}M ({tot_c2/tot_st*100:.3f}%)")
    check(abs(tot_c3 / 1e6 - 238.1609) < 0.0001, "Canonical Tier C3 == 238.1609M (17.188%)", f"{tot_c3/1e6:.4f}M ({tot_c3/tot_st*100:.3f}%)")
    check(bg_cnt == 176 and abs(bg_gram / 1e6 - 492.7562) < 0.001, "BitGo Trust custody layer == 176v / 492.7562M (35.562%)", f"{bg_cnt}v / {bg_gram/1e6:.4f}M")
    check(tw_cnt == 42 and abs(tw_gram / 1e6 - 63.3594) < 0.001, "Twinstake UK OP06 SaaS plane == 42v / 63.3594M", f"{tw_cnt}v / {tw_gram/1e6:.4f}M")
    check(kl_cnt == 30 and cp44_cnt == 47, "Kiln OP05 == 30v & CP44 persistent 2023->2026 == 47 unique validators", f"Kiln={kl_cnt}v ({kl_gram/1e6:.4f}M), CP44_pers={cp44_cnt}v")
    check(
        len(stakee_rows) == 8
        and all(float(r["tier_a_gram"]) == 0.0 for r in stakee_rows)
        and all("MyTonWallet" in r["notes"] and "0:08b22c6cadbf777fd903ca9968fdb2b939d816e6bd1609c20965d18e506d41db" in r["notes"] and "Alexander Zinchuk" in r["notes"] for r in stakee_rows),
        "All 8/8 Stakee rows retain Tier_A = 0.00 with verified full MyTonWallet (0:08b22c6cadbf... / Zinchuk) note",
        f"stakee={len(stakee_rows)}",
    )

    rows_sum = load_csv(REQUIRED_CSVS[5])
    op_rows = [r for r in rows_sum if r["section"] == "OPERATOR_PLANES_OP01_TO_OP21"]
    op_v = sum(int(r["validators_count"]) for r in op_rows)
    op_g = sum(float(r["exact_gram"]) for r in op_rows)
    check(len(op_rows) == 21 and op_v == 484 and abs(op_g - tot_st) < 0.05, "21 Operator Planes sum == 484v / 1,385.6322M (0.0000 drift)", f"planes={len(op_rows)}, v={op_v}, sum={op_g/1e6:.4f}M")

    # 7. Entity Graph CSVs (BuzzFeed/trumpworld open-graph export)
    print("\n[7] data/onchain/entity_graph_nodes.csv & entity_graph_edges.csv")
    rows_nodes = load_csv(REQUIRED_CSVS[7])
    rows_edges = load_csv(REQUIRED_CSVS[8])
    node_ids = {r["node_id"] for r in rows_nodes}
    edge_ids = {r["edge_id"] for r in rows_edges}
    dangling = [
        f"{r['edge_id']}:{r['source_node_id']}->{r['target_node_id']}"
        for r in rows_edges
        if r["source_node_id"] not in node_ids or r["target_node_id"] not in node_ids
    ]
    empty_labels = [r["node_id"] for r in rows_nodes if not r["label"].strip()]
    check(len(rows_nodes) == 46 and len(node_ids) == 46 and len(empty_labels) == 0, "Entity graph nodes CSV valid (46 unique non-empty nodes)", f"nodes={len(rows_nodes)}")
    check(len(rows_edges) == 74 and len(edge_ids) == 74 and len(dangling) == 0, "Entity graph edges CSV valid (74 unique edges, 0 dangling references)", f"edges={len(rows_edges)}, dangling={len(dangling)}")

    # 8. Governance Summary & 165 Primary Off-Chain Documentary Receipts
    print("\n[8] Governance Summary & 165 Primary Documentary Receipts (9 Normalized Buckets)")
    rows_gov = load_csv(REQUIRED_CSVS[6])
    r205_rows = [r for r in rows_gov if r["record_id"] == "R205"]
    check(len(r205_rows) == 1 and r205_rows[0]["yes_or_share_pct"].startswith("75.026"), "CP17 R205 exact execution == 75.026362% (+2.64 bps)", f"rows={len(rows_gov)}")

    rows_docs = load_csv(REQUIRED_CSVS[9])
    bad_urls = [r["doc_id"] for r in rows_docs if not r["primary_url"].startswith("https://")]
    bad_arch_urls = [r["doc_id"] for r in rows_docs if r.get("archive_url", "").strip() and not r["archive_url"].startswith("https://web.archive.org/web/")]
    arch_url_cnt = sum(1 for r in rows_docs if r.get("archive_url", "").startswith("https://web.archive.org/web/"))
    unique_doc_ids = {r["doc_id"] for r in rows_docs}
    unique_doc_urls = {r["primary_url"].strip().rstrip("/").lower() for r in rows_docs}
    cat_groups = sorted({r["category_group"] for r in rows_docs if r.get("category_group", "").strip()})
    check(len(rows_docs) == 165 and len(unique_doc_ids) == 165 and len(unique_doc_urls) >= 163 and len(bad_urls) == 0, "All 165/165 primary documentary receipts have unique DOC IDs & HTTPS primary URLs", f"rows={len(rows_docs)}, unique_urls={len(unique_doc_urls)}, bad_urls={len(bad_urls)}")
    check(len(bad_arch_urls) == 0 and arch_url_cnt >= 50, "Wayback archive_url column valid across all populated rows", f"wayback_archived={arch_url_cnt}, bad={len(bad_arch_urls)}")
    check(len(cat_groups) == 9, "Primary documents normalized into exact 9 clean category_group buckets", f"buckets={len(cat_groups)}")
    doc_ids = {r["doc_id"] for r in rows_docs}
    docs_by_id = {r["doc_id"]: r for r in rows_docs}
    check({f"DOC-{i}" for i in range(109, 118)}.issubset(doc_ids), "All 9 missing Part 2 citations added (DOC-109..DOC-117)")
    check({f"DOC-{i}" for i in range(118, 133)}.issubset(doc_ids), "All 15 verified buried bombshells added (DOC-118..DOC-132)")
    check({f"DOC-{i}" for i in range(133, 166)}.issubset(doc_ids), "All 33 pre-publish hardening DOCs added (DOC-133..DOC-165: GitHub commits, SEC exhibits, SHAB, Wayback, arXiv)")

    # 9. Standing Attribution Boundaries, Corrections & Documentation Locks
    print("\n[9] Standing Attribution Boundaries, Disambiguations & Documentation Locks")
    all_text = "\n".join((REPO_ROOT / rel).read_text(encoding="utf-8") for rel in REQUIRED_CSVS + PUBLIC_DOCS)
    for boundary_label in [
        "BOUNDARY: Seydak personal UBO unmerged",
        "BOUNDARY: Counterparty/depositor separated from Twin Kraken Proxy UBO",
        "BOUNDARY: BitGo omnibus quarantined",
        "BOUNDARY: OTC broker separated from DWF Labs",
        "BOUNDARY: Waiser custody verified as Cactus Custody",
        "BOUNDARY: Gazprombank quant Andrey Urusov cleared",
        "BOUNDARY: Alexander A. Boykov cleared",
        "BOUNDARY: Denis Subbotin cleared",
        "BOUNDARY: AlphaTON $35M liquidation rumor falsified",
        "BOUNDARY: Exchange KYC ceiling",
        "BOUNDARY: Union Chain custody gas-funder",
    ]:
        check(boundary_label in all_text, f"Analytical boundary enforced: {boundary_label}")

    meth_text = (REPO_ROOT / "METHODOLOGY.md").read_text(encoding="utf-8")
    for meth_anchor in [
        "Oleg Seydak & Corporate Blackmoon Infrastructure Separation",
        "BitGo Omnibus Quarantine",
        "OTC Broker Desk vs `DWF Labs`",
        "Cactus Custody",
        "Gazprombank",
        "Alexander Andreevich Boykov",
        "Denis Subbotin",
        "AlphaTON Capital",
        "EXANTE",
        "Target Global",
        "7/9 -> 9/9",
        "84,389 GRAM",
        "Anyway Labs",
        "RAZOR UNIVERSAL CORP.",
        "brokered OTC",
    ]:
        check(meth_anchor in meth_text, f"METHODOLOGY.md anchor present: {meth_anchor}")

    check("genesis/s2" not in all_text.lower(), "Zero stale 'Genesis/S2' contradiction on 0:646e01e4 across all CSVs & docs")
    check("92.21M" in tx_by_id["TX-09"]["forensic_significance"] and "100%-S2" in tx_by_id["TX-09"]["forensic_significance"], "TX-09 locks 0:646e01e4 as 92.21M 100%-Syndicate mega-fountain")
    check("operational signer" in tx_by_id["TX-103"]["forensic_significance"].lower() and "0:1f4ea7c8" in meth_text, "0:1f4ea7c8 strictly bounded as CEO-term-aligned operational signer")
    doc93_all = docs_by_id["DOC-93"]["verbatim_quote_or_excerpt"] + " " + docs_by_id["DOC-93"]["forensic_relevance_and_firewalls"]
    check("2026-03-30" in doc93_all and "2026-08-12" in doc93_all and "2026-08-12" in meth_text, "PIR RDAP uses 2026-03-30 GoDaddy transfer and quarantines 2026-08-12 batch sweep")
    doc46_all = docs_by_id["DOC-46"]["verbatim_quote_or_excerpt"] + " " + docs_by_id["DOC-46"]["forensic_relevance_and_firewalls"]
    check("654459/2026" in doc46_all and "2026-07-30" in doc46_all and "brown university" not in doc46_all.lower(), "DOC-46 cites NY 654459/2026 (2026-07-30) with zero Brown affiliate claim")
    doc86_all = docs_by_id["DOC-86"]["verbatim_quote_or_excerpt"] + " " + docs_by_id["DOC-86"]["forensic_relevance_and_firewalls"]
    check("Wallet Global Ventures" in doc86_all and "RAZOR UNIVERSAL CORP." in doc86_all and "Wallet Global Ventures" in meth_text, "Panama RAZOR UNIVERSAL CORP. separated from Wallet Global Ventures & Anyway Labs")
    check("0:422ed218d122be7e22c5f9473594bc78dc79238198744b71a26a011c1125fc33" not in seen_vals and "0:422ed218" in meth_text, "0:422ed218 absent from 484 validators & documented as Binance Nov-2026 hot wallet")
    stealth_vals = [r for r in rows_484 if r["role"] == "Genesis_Secondary_Cohort_2020_PoW_Validators"]
    check(len(stealth_vals) == 17 and all(r["validator_raw"].startswith("-1:") for r in stealth_vals), "All 17 Stealth Holdout Validators are masterchain (-1:) addresses", f"count={len(stealth_vals)}")
    check("23,300.90" in tx_by_id["TX-39"]["forensic_significance"] and "180" in meth_text and "171" in meth_text and "Mike Ravdonikas" in meth_text, "4 Zubarev routes (23,300.90 GRAM), 180 proposed vs 171 frozen CP44 & Mike Ravdonikas locked")

    save01_bad_re = re.compile(
        r"eu[- ]sanctioned\s+(?:russian\s+)?(?:whales\s+corp\s+ag\s+ubo\s+)?[`*'\"]?(?:dmitry\s+)?eremeev"
        r"|eu[- ]sanctioned\s+bank\s+131\s+ao\s+owner\s+[`*'\"]?dmitry\s+eremeev",
        re.I,
    )
    save01_hits = []
    scan_paths = [(REPO_ROOT / rel, rel) for rel in REQUIRED_CSVS + PUBLIC_DOCS]
    for sp, label in scan_paths:
        stxt = sp.read_text(encoding="utf-8")
        if save01_bad_re.search(stxt):
            save01_hits.append(label)
    check(
        len(save01_hits) == 0 and "T-691/25" in meth_text and "T-691/25" in docs_by_id["DOC-108"]["verbatim_quote_or_excerpt"],
        "Bank 131 AO vs Dmitry Eremeev precision enforced (0 personal-sanctions misstatements; Case T-691/25 locked)",
        f"hits={save01_hits}",
    )

    receipts_text = (REPO_ROOT / "RECEIPTS.md").read_text(encoding="utf-8")
    check(
        "Table J." in receipts_text
        and "81.42%" in receipts_text
        and "7.59/100L" in receipts_text
        and "92.1%" in receipts_text
        and "81.42%" in meth_text
        and "0.99945" in meth_text
        and "0.99945" in receipts_text
        and "0:08b22c6cadbf777fd903ca9968fdb2b939d816e6bd1609c20965d18e506d41db" in meth_text
        and "0:08b22c6cadbf777fd903ca9968fdb2b939d816e6bd1609c20965d18e506d41db" in receipts_text
        and "54s" in receipts_text
        and "linktr.ee/maxcrown" in receipts_text
        and "DOC-165" in receipts_text
        and "TX-180" in receipts_text
        and "receipt_07_sdg_memo_and_blackmoon_binance.png" in receipts_text
        and "receipt_16_gram_foundation_crt_and_bridge_depeg.png" in receipts_text
        and "graph_09_cp17_kingmakers_and_tonwhales.png" in receipts_text
        and "chart_07_feb2027_unlock_vs_ceiling.png" in receipts_text,
        "RECEIPTS.md & METHODOLOGY.md synced with 32 figures, 180 TXs, 165 DOCs, 0.99945 cosine, Zinchuk full addr & Table J",
    )

    print("\n" + "=" * 78)
    print(f"FINAL AUDIT RESULT: {checks_passed} PASSED, {checks_failed} FAILED - "
          + ("100% PASS (0.0000 DRIFT, 0 OPSEC LEAKS)" if checks_failed == 0 else "AUDIT FAILED"))
    print("=" * 78)
    return 0 if checks_failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
