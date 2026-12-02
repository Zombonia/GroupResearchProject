"""Quick, single-file presentation demo of our Argon2 follow-up research.

Run: python optimizer_demo.py all             (pause between sections)
     python optimizer_demo.py all --no-pause  (quick rehearsal)
     python optimizer_demo.py 3               (live optimizer only)
Sections 1-4 need only argon2-cffi. Optional section 5 needs Hashcat 8.x
and a compatible GPU. Run 5 --hashcat PATH --backend cuda --device-id 1.
The default all command excludes section 5 to keep the presentation short.
This is a teaching demo, not the full optimizer or a security recommendation.
Data: Zombonia/GroupResearchProject, Argon2_Optimizer/profiles/rtx4090.json;
Previous_Experiments/Experiment_7/exp7_stacking/results/exp7_result_check_500/ranking.csv;
Argon2_Optimizer/validation/replay/replay_summary.json; root README.md.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
import statistics
import time
from dataclasses import dataclass

from argon2.low_level import Type, hash_secret, hash_secret_raw, verify_secret

# Real measured RTX 4090 / Hashcat 8.0.0 data (six entries, not the full grid).
# Keys: (memory MiB, passes, lanes); values: individual stored GPU H/s samples.
GPU_PROFILE = {
    (64, 3, 4): [1379, 1379, 1385, 1388, 1402, 1392, 1382, 1386, 1394, 1388,
                 1393, 1400, 1391, 1396, 1397, 1396, 1394, 1386, 1395, 1388],
    (64, 4, 8): [1011, 1013, 1016, 1015, 1024, 1013, 1017, 1017, 1014, 1011,
                 1014, 1010, 1013, 1013, 1017, 1016, 1018, 1015, 1014, 1014],
    (64, 6, 8): [691, 699, 699, 695, 698, 694, 698, 696, 697, 699,
                 699, 693, 698, 701, 695, 699, 696, 699, 697, 696],
    (128, 3, 4): [757, 741],
    (128, 4, 8): [527, 527],
    (128, 6, 8): [330, 341],
}
REFERENCE = (64, 3, 4)
PASSWORD = b"public synthetic presentation input"
SALT = hashlib.sha256(b"presentation salt").digest()[:16]


def heading(title):
    print("\n" + "=" * 68 + "\n" + title + "\n" + "=" * 68, flush=True)


def name(config):
    m, t, p = config
    return f"m={m:3} MiB, t={t}, p={p}"


def argon2_hash(config, password=PASSWORD):
    """The Python binding calls the compiled C implementation of Argon2id."""
    m, t, p = config
    return hash_secret_raw(password, SALT, t, m * 1024, p, 32, Type.ID,
                           version=19)


def hybrid_hash():
    """Small illustrative cascade, not an exact rerun of Experiment 7."""
    intermediate = argon2_hash(REFERENCE)
    return hashlib.pbkdf2_hmac("sha3_224", intermediate, SALT, 25_000, 32)


def timed(operation, samples=2):
    """Measure wall-clock latency and total process CPU time separately."""
    latencies, cpu_times = [], []
    for _ in range(samples):
        wall_start, cpu_start = time.perf_counter(), time.process_time()
        operation()
        cpu_times.append(1000 * (time.process_time() - cpu_start))
        latencies.append(1000 * (time.perf_counter() - wall_start))
    return latencies, cpu_times


def show_hybrids():
    heading("1. HYBRIDS: why we stopped stacking algorithms")
    print("Live example: Argon2id alone versus Argon2id + PBKDF2-SHA3.")
    print("The short PBKDF2 stage is illustrative; it is not our full experiment.")
    argon2_hash(REFERENCE)  # Warm up the library before timing.
    solo, _ = timed(lambda: argon2_hash(REFERENCE))
    hybrid, _ = timed(hybrid_hash)
    print(f"  Standalone latency: {statistics.median(solo):.2f} ms")
    print(f"  Hybrid latency:     {statistics.median(hybrid):.2f} ms")
    print("\nHistorical Experiment 7 (500 rounds; not measured live):")
    print("  Best standalone latency x concurrent CPU H/s: 1.657899")
    print("  Best hybrid latency x concurrent CPU H/s:     1.870736")
    print("  Lyra2 + Argon2id: 18.62 -> 17.43 H/s vs its own anchor,")
    print("  but latency rose from 97.73 to 107.34 ms.")
    print("  All 10 confirmed hybrids reduced anchor throughput; none beat")
    print("  tuned standalone Argon2 on our tradeoff score (lower is better).")
    print("  CPU throughput was an attacker proxy, not a GPU measurement.")


def show_gpu_data():
    heading("2. GPU PROFILE: reuse measured attacker throughput")
    print("Stored RTX 4090 / Hashcat measurements; no GPU is running now.")
    print(f"{'Configuration':27} {'Median H/s':>11} {'Max H/s':>10} {'Runs':>6}")
    for config, samples in GPU_PROFILE.items():
        print(f"{name(config):27} {statistics.median(samples):11.1f} "
              f"{max(samples):10.0f} {len(samples):6}")
    before = statistics.median(GPU_PROFILE[REFERENCE])
    after = statistics.median(GPU_PROFILE[(64, 4, 8)])
    print(f"\nHistorical CPU/GPU asymmetry: {(1-after/before)*100:.1f}% lower GPU H/s")
    print("  Historical CPU latency: 31.50 -> 29.96 ms; CPU time increased.")
    print("  The complete profile has 579 entries, including 193 Argon2id.")
    print("  Our collector runs synthetic Hashcat jobs, validates GPU identity,")
    print("  and saves measurements with checkpoints for pause/resume.")
    print("  Profile maximum is an observed value, not a universal attacker bound.")


@dataclass
class Result:
    config: tuple
    gpu_hps: float
    latency_ms: float
    cpu_ms: float
    worst_latency_ms: float


def gpu_rank(config):
    """Same ordering idea as the full optimizer: max, median, stable key."""
    samples = GPU_PROFILE[config]
    return max(samples), statistics.median(samples), config


def measure_candidate(config, limit):
    """Tiny screening + confirmation, with only a latency constraint."""
    latencies, _ = timed(lambda: argon2_hash(config))
    if max(latencies) > limit:
        return None, max(latencies)
    # Independent repeat measurements; reject if any confirmation exceeds cap.
    confirmation, cpu = timed(lambda: argon2_hash(config))
    worst = max(latencies + confirmation)
    if worst > limit:
        return None, worst
    return Result(config, max(GPU_PROFILE[config]),
                  statistics.median(confirmation), statistics.median(cpu), worst), worst


def show_optimizer(limit=100, gpu_target=1000):
    heading("3. LIVE OPTIMIZER: test local CPU, rank by stored GPU speed")
    print(f"Latency cap: {limit:g} ms; memory cap: 128 MiB; six demo candidates.")
    print("All candidates are Argon2id, with >=64 MiB and >=3 passes.")
    print("Sorted by lowest observed GPU throughput first:", flush=True)
    argon2_hash(REFERENCE)  # Untimed warm-up.
    feasible, guided_checks = [], None
    for index, config in enumerate(sorted(GPU_PROFILE, key=gpu_rank), 1):
        result, worst = measure_candidate(config, limit)
        print(f"  {index}. {name(config)} | GPU {max(GPU_PROFILE[config]):4g} H/s"
              f" | CPU worst {worst:7.2f} ms | {'PASS' if result else 'FAIL'}",
              flush=True)
        if result:
            feasible.append(result)
            if guided_checks is None:
                guided_checks = index
                print("     ^ Guided maximum-defense search can stop here.")
    # Continue past early stop solely to demonstrate the other objectives.
    if not feasible:
        print("No candidate passed. The real tool also refuses to weaken policy.")
        return
    print(f"\nGuided search: {guided_checks}/{len(GPU_PROFILE)} candidate checks.")
    print("We continued screening to illustrate the other four modes:")
    target = [r for r in feasible if r.gpu_hps <= gpu_target]
    choices = [
        ("Maximum defense", feasible[0]),
        ("Balanced", min(feasible, key=lambda r: (r.latency_ms/1000*r.gpu_hps,
                                                  gpu_rank(r.config)))),
        ("Responsiveness", min(target, key=lambda r: (r.latency_ms, gpu_rank(r.config)))
         if target else None),
        ("Resource efficiency", min(target, key=lambda r: (r.cpu_ms, r.config[0],
                                                            gpu_rank(r.config)))
         if target else None),
    ]
    for label, result in choices:
        if result is None:
            print(f"  {label:21}: no feasible choice under {gpu_target:g} GPU H/s")
        else:
            print(f"  {label:21}: {name(result.config)} | {result.latency_ms:.1f} ms"
                  f" | {result.gpu_hps:g} H/s")
    # A small Pareto frontier: no other result is better in every dimension.
    def metrics(r):
        return r.gpu_hps, r.latency_ms, r.cpu_ms, r.config[0]

    frontier = [r for r in feasible if not any(
        all(a <= b for a, b in zip(metrics(other), metrics(r)))
        and any(a < b for a, b in zip(metrics(other), metrics(r)))
        for other in feasible)]
    print(f"  Comprehensive        : {len(frontier)} non-dominated candidate(s)")
    for result in frontier:
        print(f"    {name(result.config)} | CPU {result.cpu_ms:.1f} ms"
              f" | GPU {result.gpu_hps:g} H/s")
    print("\nTeaching subset: no concurrent workload, RSS or p95 measurements.")
    print("The full optimizer has more candidates, constraints, and repetitions.")
    print("Live results vary by CPU; stored GPU data are unchanged.")


def show_validation():
    heading("4. VALIDATION: correctness and reproducibility")
    # The same known-answer vector used by the full optimizer self-test.
    expected = (b"$argon2id$v=19$m=65536,t=3,p=1$FBMjI4RJBhIykCgol1KEJA$"
                b"2ky5GAdhT1kH4kIgPN/oERE3Taiy43vNN70a3HpiKQU")
    assert verify_secret(expected, b"hashcat", Type.ID)
    print("Live Argon2id known-answer verification: PASS")
    print("\nHistorical replay (saved results, not rerun here):")
    exhaustive, guided = 2164, 823
    print(f"  80/80 matching outcomes (75 feasible); {guided}/{exhaustive} checks.")
    print(f"  Candidate checks reduced by {100*(1-guided/exhaustive):.2f}%.")
    print("  Same historical point estimates, not a measured runtime speedup.")
    print("\nHistorical Windows tests, using the same RTX 4090 profile:")
    print("  Desktop: 128 MiB, t=6, p=8; 88.52 ms CPU; 341 H/s stored GPU.")
    print("  Laptop:   64 MiB, t=6, p=8; 82.82 ms CPU; 701 H/s stored GPU.")
    print("  Different defender hardware produces different recommendations.")
    print("  See AI_AUDIT.md for AI use, verification and known failures.")


# Optional GPU demonstration. The device/status parsers below come from the
# actual v4.4 collector, including the multi-GPU attribution and watchdog fixes.
def available_backends(system=None):
    system=system or platform.system()
    if system=='Darwin': return ('metal','opencl')
    if system in ('Windows','Linux'): return ('cuda','hip','opencl')
    return ('opencl',)

def backend_flags(backend):
    system=platform.system()
    if backend not in available_backends(system): raise ValueError(f'{backend} is not supported by this collector on {system}.')
    # Hashcat exposes the Metal-ignore flag only in Apple builds.
    apis=['hip','cuda','opencl']+(['metal'] if system=='Darwin' else [])
    return [f'--backend-ignore-{api}' for api in apis if api!=backend]+(['-D','2'] if backend=='opencl' else [])

def device_info(text,backend,device_id):
    section=None; found=[]; current=None
    for line in text.splitlines():
        s=line.strip()
        if s in ('CUDA Info:','OpenCL Info:','HIP Info:','Metal Info:'):
            section=s.split()[0].lower(); current=None
        # Platform metadata is not device metadata. End the current device
        # record before parsing a new platform (e.g. NVIDIA followed by Intel).
        if re.match(r'(?:OpenCL|CUDA|HIP|Metal) Platform ID #\d+',s,re.I):
            current=None
            continue
        match=re.match(r'Backend Device ID #(\d+)',s)
        if match:
            current={} if section==backend and int(match.group(1))==device_id else None
            if current is not None: found.append(current)
        elif current is not None:
            m=re.match(r'([\w.()]+)\s*:\s*(.*)',s)
            if m:
                key=m.group(1).rstrip('.')
                if key in current: raise ValueError(f'Duplicate device metadata field {key}; refusing ambiguous device identity.')
                current[key]=m.group(2)
    if len(found)!=1 or not found[0].get('Name'): raise ValueError('Selected GPU ID not found for this backend. Use Hashcat -I to find its backend device ID.')
    d=found[0]
    if backend=='opencl' and d.get('Type','').upper()!='GPU': raise ValueError('Selected OpenCL device is not a GPU.')
    result={k:v for k,v in d.items() if k in ('Name','Type','Memory.Total','Processor(s)','PCI.Addr.BDF','PCI.Addr.BDFe','Driver.Version','Version','Vendor')}
    version=re.search(r'CUDA\.Version\.*:\s*(.+)',text)
    if version and backend=='cuda':result['CUDA.Version']=version.group(1).strip()
    return result

def parse_status(text,name,device_id):
    samples=[]; terminal=None
    for line in text.splitlines():
        try: o=json.loads(line.strip())
        except ValueError: continue
        if not isinstance(o,dict) or 'status' not in o: continue
        terminal=o['status']
        if terminal!=3: continue
        ds=o.get('devices',[])
        if len(ds)!=1 or ds[0].get('device_type')!='GPU' or ds[0].get('device_id')!=device_id or ds[0].get('device_name')!=name:
            raise ValueError('GPU status device does not match selected GPU; refusing measurement.')
        d=ds[0]; h=d.get('speed',0)
        if isinstance(h,(float,int)) and math.isfinite(h) and h>0: samples.append(d)
    return samples,terminal

def thermal(text):
    # Match actual v8 watchdog events, NOT its normal "Temperature abort trigger set to 85c" banner.
    clean=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',text)
    return any(re.search(r'\bTemperature limit on (?:GPU #\d+|Bridge unit #\d+|the candidate generator) reached, aborting\b',line,re.I) for line in clean.splitlines())

def temperature_samples(text,name,device_id):
    # Safety checks include startup and terminal samples, even if speed is zero.
    temps=[]
    for line in text.splitlines():
        try: o=json.loads(line.strip())
        except ValueError: continue
        if not isinstance(o,dict) or 'status' not in o: continue
        for d in o.get('devices',[]):
            if d.get('device_id')!=device_id or d.get('device_name')!=name or d.get('device_type')!='GPU': continue
            v=d.get('temp')
            if type(v) in (int,float) and math.isfinite(v) and v>=0: temps.append(v)
    return temps



def find_hashcat(explicit):
    """Use an explicitly chosen engine, PATH, or an unambiguous app cache."""
    if explicit:
        return Path(explicit.strip('"')).expanduser().resolve()
    found = shutil.which("hashcat.exe") or shutil.which("hashcat")
    if found:
        return Path(found).resolve()
    local = os.environ.get("LOCALAPPDATA")
    if local:
        cache = Path(local) / "Argon2Optimizer" / "gpu_engines"
        engines = sorted(cache.glob("hashcat-8.0.0-*/hashcat.exe"))
        if len(engines) == 1:
            return engines[0].resolve()
    return None


def show_live_gpu(args):
    heading("5. LIVE GPU COLLECTION: one synthetic Argon2id configuration")
    print("Optional: 10-second measured workload; Hashcat startup adds time.")
    print("One overall 45-second subprocess budget; no retries or full sweep.")
    exe = find_hashcat(args.hashcat)
    if exe is None or not exe.is_file():
        print("SKIPPED: Hashcat 8.x not found. Supply --hashcat PATH to the executable.")
        print("Use the existing installed/bundled engine; no automatic download.")
        return False
    backend = args.backend or ("metal" if platform.system() == "Darwin" else "cuda")
    device_id = args.device_id
    # New directory prevents this short run overwriting the research database.
    out = Path(tempfile.mkdtemp(prefix="gpu_demo_", dir=Path.cwd()))
    deadline = time.monotonic() + 45
    print(f"Engine: {exe} | Backend: {backend} | Device ID: {device_id}")
    print(f"Output: {out}", flush=True)

    def run_hashcat(label, flags):
        # Cap total subprocess time, including initialization, not only --runtime.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Presentation GPU time budget exhausted")
        print(f"  {label} ...", flush=True)
        log = out / (label + ".txt")
        try:
            result = subprocess.run([str(exe), *map(str, flags)], cwd=exe.parent,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, encoding="utf-8",
                                    errors="replace", timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            partial = exc.stdout or b""
            log.write_text(partial.decode("utf-8", "replace") if isinstance(partial, bytes)
                           else partial, encoding="utf-8")
            raise TimeoutError(f"{label} exceeded the time budget; inspect log") from exc
        log.write_text(result.stdout, encoding="utf-8")
        if thermal(result.stdout):
            raise ValueError("GPU temperature watchdog aborted; no result accepted")
        return result

    try:
        flags = backend_flags(backend)
        version = run_hashcat("version", ["--version"])
        if version.returncode != 0 or not re.search(r"\bv?8\.\d+\.\d+\b", version.stdout):
            raise ValueError("Hashcat 8.x required")
        info = run_hashcat("device_info", ["-I", *flags])
        if info.returncode != 0:
            raise ValueError("Device query failed; check backend/device ID in device_info.txt")
        device = device_info(info.stdout, backend, device_id)
        print(f"  Verified GPU identity: {device['Name']}")

        # Generate our own public test hash, never a user-supplied hash/password.
        m, t, p = REFERENCE
        secret = b"EXP8-synthetic-public!"
        salt = hashlib.sha256(b"exp8-public-salt/id_m64_t3_p4/0").digest()[:16]
        target = out / "synthetic.phc"
        target.write_bytes(hash_secret(secret, salt, t, m*1024, p, 32, Type.ID, version=19)+b"\n")
        print(f"  Synthetic PHC hash generated: {name(REFERENCE)}")
        print(f"  {target.read_text().strip()}")
        known, answer, workload = [out / x for x in ("known.txt", "answer.txt", "workload.txt")]
        known.write_bytes(secret+b"\n")
        # Same public synthetic workload pattern as our original collector.
        with workload.open("w", encoding="ascii", newline="\n") as f:
            for i in range(1_000_000):
                f.write(f"EXP8-synthetic-{i:07d}\n")
        common = ["-m", "34000", "-a", "0", "-d", str(device_id),
                  "--potfile-disable", "--restore-disable", "--logfile-disable",
                  "--hwmon-temp-abort", "85", *flags]
        verify = run_hashcat("verify", common+["--outfile", answer, "--outfile-format", "2", target, known])
        if verify.returncode != 0 or not answer.exists() or answer.read_bytes().strip() != secret:
            raise ValueError("GPU known-input verification failed; inspect verify.txt")
        print("  Known-input GPU verification: PASS")
        answer.unlink()
        bench = run_hashcat("benchmark", common+["-w", "3", "--status", "--status-json",
                             "--status-timer", "2", "--runtime", "10", target, workload])
        samples, terminal = parse_status(bench.stdout, device["Name"], device_id)
        temps = temperature_samples(bench.stdout, device["Name"], device_id)
        if not temps or max(temps) >= 85:
            raise ValueError("Missing temperature telemetry or unsafe temperature; no result accepted")
        if terminal not in (5, 11) or bench.returncode not in (0, 1, 4) or len(samples) < 3:
            raise ValueError(f"Insufficient valid status samples (status={terminal}, samples={len(samples)})")
        # Discard first running status sample as in the full collector.
        speeds = [d["speed"] for d in samples[1:]]
        speed = statistics.median(speeds)
        print(f"  Measured status samples after warm-up: {speeds} H/s")
        print(f"  Live median GPU throughput: {speed:.1f} H/s | max temperature: {max(temps):g} C")
        # A self-contained one-entry teaching profile, in the same entry format
        # as the reusable database. Different duration and one repetition: do not merge.
        manifest = dict(protocol="presentation-only-10s", backend=backend, device_id=device_id,
                        device=device, hashcat_version=version.stdout.strip(), gpu_seconds=10,
                        rounds=1, config="id_m64_t3_p4", verified_input=True,
                        target_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),
                        created=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        manifest_path = out / "manifest.json"
        manifest_path.write_text(json.dumps(manifest, indent=2)+"\n", encoding="utf-8")
        source_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
        profile = dict(schema_version=1, profile_id=out.name, device=device["Name"],
                       argon2_version=19, hash_bytes=32, salt_bytes=16,
                       sources=[dict(manifest, manifest_sha256=source_hash)],
                       entries={"id_m64_t3_p4":dict(variant="id", memory_mib=m, t=t, p=p,
                                hps_rounds=[speed], stage="presentation", verified_input=True,
                                source_manifest_sha256=source_hash)},
                       warning="Single short demonstration only; do not merge into research profiles.")
        (out / "gpu_profile_demo.json").write_text(json.dumps(profile, indent=2)+"\n", encoding="utf-8")
        print(f"  Saved: {out / 'gpu_profile_demo.json'}")
        print(f"  Historical RTX 4090 reference maximum: {max(GPU_PROFILE[REFERENCE]):g} H/s")
        print("  This is one short live measurement, not the original 18-second repeated protocol.")
        print("  The embedded research profile remains unchanged.")
        return True
    except (OSError, ValueError, TimeoutError, KeyError) as exc:
        print(f"GPU DEMO SKIPPED/FAILED: {exc}")
        print(f"No profile accepted. Raw logs: {out}")
        print("Continue using section 2's historical measurements; do not present those as live.")
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("section", nargs="?", choices=["1", "2", "3", "4", "5", "all"])
    parser.add_argument("--latency-ms", type=float, default=100)
    parser.add_argument("--gpu-target", type=float, default=1000)
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("--hashcat", help="Path to existing Hashcat 8.x executable")
    parser.add_argument("--backend", choices=available_backends(), help="GPU backend (default CUDA, or Metal on macOS)")
    parser.add_argument("--device-id", type=int, default=1, help="Hashcat backend device ID")
    args = parser.parse_args()
    if not 1 <= args.device_id <= 128:
        parser.error("device ID must be between 1 and 128")
    if not (0 < args.latency_ms < float("inf") and 0 < args.gpu_target < float("inf")):
        parser.error("limits must be finite and positive")
    sections = [show_hybrids, show_gpu_data,
                lambda: show_optimizer(args.latency_ms, args.gpu_target), show_validation,
                lambda: show_live_gpu(args)]
    labels = ["Hybrid experiment", "GPU profile and asymmetry",
              "Live parameter optimizer and modes", "Validation",
              "OPTIONAL live GPU collection (one configuration)"]

    def run(choice):
        ids = range(4) if choice == "all" else [int(choice)-1]
        for index in ids:
            sections[index]()
            if choice == "all" and index < 3 and not args.no_pause:
                input("\nPress Enter for the next section...")

    if args.section:
        run(args.section)
    else:
        while True:
            print("\nArgon2 follow-up research | short presentation demo")
            for i, label in enumerate(labels, 1):
                print(f"  {i}. {label}")
            choice = input("  all. Run sections 1-4  |  q. Quit\n> ").strip().lower()
            if choice == "q":
                break
            if choice in ("1", "2", "3", "4", "5", "all"):
                run(choice)
            else:
                print("Choose 1-5, all, or q.")


if __name__ == "__main__":
    main()
