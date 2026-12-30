"""A deployed contract rebuilt as a local Foundry project from its verified sources on Sourcify (any EVM chain it covers,
Solidity or Vyper). Never touches the chain: only HTTP GETs to Sourcify. Proxies are followed to their implementations."""

import hashlib
import posixpath
import json
import re
import urllib.error
import urllib.request
from pathlib import Path

import tomli_w

API = "https://sourcify.dev/server/v2"
FIELDS = "sources,metadata,compilation,proxyResolution"
CHAINS = {
    "ethereum": 1, "optimism": 10, "bsc": 56, "gnosis": 100, "polygon": 137, "sonic": 146, "zksync": 324, "mantle": 5000,
    "base": 8453, "arbitrum": 42161, "celo": 42220, "avalanche": 43114, "linea": 59144, "berachain": 80094, "blast": 81457,
    "scroll": 534352, "sepolia": 11155111,
}  # fmt: skip
EXPLORERS = {
    "etherscan.io": 1, "sepolia.etherscan.io": 11155111, "optimistic.etherscan.io": 10, "bscscan.com": 56, "gnosisscan.io": 100,
    "polygonscan.com": 137, "sonicscan.org": 146, "mantlescan.xyz": 5000, "basescan.org": 8453, "arbiscan.io": 42161,
    "celoscan.io": 42220, "snowtrace.io": 43114, "lineascan.build": 59144, "berascan.com": 80094, "blastscan.io": 81457,
    "scrollscan.com": 534352,
}  # fmt: skip
MAX_IMPLEMENTATIONS = 20
ADDRESS = r"0x[0-9a-fA-F]{40}"


def http_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "intrpt"})  # generic client name, no personal data
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 - fixed https API
        return json.loads(r.read())


def parse_ref(ref: str) -> tuple[int, str] | None:
    """(chain id, address) from `<chain name or id>:0x..` or a block explorer URL; None if `ref` is neither."""
    if m := re.fullmatch(rf"([a-z]+|\d+):({ADDRESS})", ref):
        name = m[1]
        if not name.isdigit() and name not in CHAINS:
            raise ValueError(f"unknown chain {name!r}: use one of {', '.join(CHAINS)} or a numeric chain id")
        return int(name) if name.isdigit() else CHAINS[name], m[2]
    if m := re.match(rf"https?://(?:www\.)?([\w.-]+)/(?:address|token)/({ADDRESS})", ref):
        if m[1] not in EXPLORERS:
            raise ValueError(f"unknown block explorer {m[1]}: use <chain id>:<address> instead")
        return EXPLORERS[m[1]], m[2]
    return None


def chain_name(chain_id: int) -> str:
    return next((n for n, i in CHAINS.items() if i == chain_id), f"chain{chain_id}")


ABSOLUTE = "_abs"  # some contracts were verified with the publisher's absolute paths


def safe_rel(path: str) -> Path | None:
    """Where to write a source path from an untrusted API: always relative, never with `..`. An absolute path goes under
    `_abs/`, which keeps the relative imports between those files working."""
    p = Path(path.replace("\\", "/"))
    if ".." in p.parts or not p.parts or p.suffix not in (".sol", ".vy", ".vyi"):
        return None
    return Path(ABSOLUTE, *p.parts[1:]) if p.is_absolute() else p


def contract(chain_id: int, address: str, get=http_json) -> dict:
    try:
        d = get(f"{API}/contract/{chain_id}/{address}?fields={FIELDS}")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            d = {}
        else:
            # Sourcify's own message (e.g. a bad checksum) is clearer than the bare HTTP status.
            try:
                reason = json.loads(e.read()).get("message") or str(e)
            except (ValueError, OSError):
                reason = str(e)
            raise ValueError(f"Sourcify rejected {address} on chain {chain_id}: {reason}") from e
    if not d.get("sources"):
        raise ValueError(f"{address} on chain {chain_id} is not verified on Sourcify (verify it there, or fetch its GitHub repo instead)")
    return d


def resolve(chain_id: int, address: str, get=http_json) -> tuple[list[dict], dict | None]:
    """The contracts to analyse: the address itself, or, behind a proxy, its implementations first and then the proxy.
    Returns (contract details, proxy info or None)."""
    top = contract(chain_id, address, get)
    proxy = top.get("proxyResolution") or {}
    impls = [i["address"] for i in proxy.get("implementations") or [] if re.fullmatch(ADDRESS, i.get("address", ""))]
    if not proxy.get("isProxy") or not impls:
        return [top], None
    details = [contract(chain_id, a, get) for a in impls[:MAX_IMPLEMENTATIONS]]
    return [*details, top], {"type": proxy.get("proxyType"), "implementations": impls}


def _sources(detail: dict) -> dict[str, str]:
    return {k: v["content"] for k, v in (detail.get("sources") or {}).items() if isinstance(v, dict) and "content" in v}


_IMPORT = re.compile(r"""^\s*import\s+(?:[^"';]*?\sfrom\s+)?["']([^"']+)["']""", re.M)


def _unused(files: dict[Path, str], roots: list[Path | None], remappings: list[str]) -> set[Path]:
    """Files a verification uploaded that the deployed contracts do not import (test mocks, second copies of a package):
    forge builds every file, so one that cannot compile would fail the whole project, and the model would read code that
    is not on chain. Nothing is dropped unless every root is known and every import they reach is found."""
    if not roots or not all(r in files for r in roots):
        return set()
    maps = [r.split(":", 1)[-1].split("=", 1) for r in remappings if "=" in r]

    def target(source: Path, name: str) -> Path | None:
        if name.startswith("."):
            name = posixpath.normpath(posixpath.join(source.parent.as_posix(), name))
        candidates = [name] + [to + name[len(prefix) :] for prefix, to in maps if name.startswith(prefix)]
        return next((p for c in candidates if (p := safe_rel(c)) and p in files), None)

    used, todo = set(), list(roots)
    while todo:
        if (p := todo.pop()) not in used:
            used.add(p)
            for name in _IMPORT.findall(files[p]):
                if not (found := target(p, name)):
                    return set()
                todo.append(found)
    return files.keys() - used


def _own_remappings(files: dict[Path, str], remappings: list[str]) -> list[str]:
    """`import "@openzeppelin/..."` with those files uploaded at that very path and no remapping: forge would not look
    there, and the missing-dependency step would fetch another version of them instead."""
    prefixes = [r.split(":", 1)[-1].split("=", 1)[0] for r in remappings]
    tops = {p.parts[0] for p in files if len(p.parts) > 1} - {ABSOLUTE}
    used = {name.split("/")[0] for text in files.values() for name in _IMPORT.findall(text) if "/" in name and not name.startswith(".") and not any(name.startswith(x) for x in prefixes)}
    return [f"{top}/={top}/" for top in sorted(tops & used)]


def write_project(details: list[dict], out: Path) -> str:
    """Write the sources of `details` (first one wins on a path clash) and a foundry.toml; returns a hash of the sources."""
    out.mkdir(parents=True, exist_ok=True)
    files: dict[Path, str] = {}
    absolute: set[str] = set()  # top folders of absolute paths, remapped for the imports that use them
    for d in details:
        for name, content in _sources(d).items():
            if not (rel := safe_rel(name)):
                raise ValueError(f"unusable source path from Sourcify: {name[:200]!r}")  # never analyse a partial contract
            files.setdefault(rel, content)
            if rel.parts[0] == ABSOLUTE:
                absolute.add(rel.parts[1])
    if not files:
        raise ValueError("Sourcify returned no usable source file")
    roots, maps = [], [f"/{top}/={ABSOLUTE}/{top}/" for top in absolute]
    for d in details:
        roots.append(safe_rel(((d.get("compilation") or {}).get("fullyQualifiedName") or "").rsplit(":", 1)[0]))
        maps += [r for r in ((d.get("metadata") or {}).get("settings") or {}).get("remappings") or [] if isinstance(r, str)]
    for p in _unused(files, roots, maps + _own_remappings(files, maps)):
        del files[p]
    h = hashlib.sha256()
    for rel in sorted(files):
        dest = out / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(files[rel])
        h.update(rel.as_posix().encode() + b"\0" + files[rel].encode())

    main = details[0]
    comp = main.get("compilation") or {}
    settings = (main.get("metadata") or {}).get("settings") or comp.get("compilerSettings") or {}
    optimizer = settings.get("optimizer") if isinstance(settings.get("optimizer"), dict) else {}
    profile = {
        "src": ".",
        "optimizer": bool(optimizer.get("enabled")),
        "optimizer_runs": int(optimizer.get("runs") or 200),
        "remappings": [r for r in settings.get("remappings") or [] if isinstance(r, str)] + [f"/{top}/={ABSOLUTE}/{top}/" for top in sorted(absolute)],
        "via_ir": bool(settings.get("viaIR")),
    }
    # The solc version is pinned only when every Solidity contract is the same >= 0.8 one: the generated tests need 0.8, so
    # for older sources forge must pick a compiler per file (tests deploy them with deployCode, see audit.py).
    versions = {((d.get("compilation") or {}).get("compilerVersion") or "").split("+")[0] for d in details if (d.get("compilation") or {}).get("language") == "Solidity"}
    if len(versions) == 1 and (v := versions.pop()) and not re.match(r"0\.[0-7]\.", v):
        profile["solc"] = v
        profile["evm_version"] = settings.get("evmVersion") or "paris"
    profile["remappings"] += _own_remappings(files, maps + profile["remappings"])
    (out / "foundry.toml").write_text(tomli_w.dumps({"profile": {"default": profile}}))
    return h.hexdigest()
