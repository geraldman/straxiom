#!/usr/bin/env python3
"""Generate lab/ansible/inventory.yml from lab/lab.yml (no external deps required)."""

from pathlib import Path
from typing import Any


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val in ("null", "~", ""):
        return None
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        return val


def _load_lab_yaml(path: Path) -> dict[str, Any]:
    try:
        import yaml  # type: ignore

        with path.open("r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    except ImportError:
        pass

    # Minimal indentation-aware parser for lab/lab.yml when PyYAML is absent on Stack VM.
    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]
    lines = path.read_text(encoding="utf-8").splitlines()

    for line_idx, raw in enumerate(lines):
        stripped_comment = ""
        in_quote = False
        quote_char = ""
        for idx, ch in enumerate(raw):
            if ch in ("'", '"') and not in_quote:
                in_quote = True
                quote_char = ch
            elif in_quote and ch == quote_char:
                in_quote = False
            elif ch == "#" and not in_quote and (idx == 0 or raw[idx - 1].isspace()):
                stripped_comment = raw[:idx]
                break
        else:
            stripped_comment = raw

        if not stripped_comment.strip():
            continue

        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        content = stripped_comment.strip()

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]

        if content.startswith("- "):
            item_val = _parse_scalar(content[2:])
            if isinstance(parent, list):
                parent.append(item_val)
            continue

        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()
        if rest == "":
            # Peek next non-empty line to distinguish dict vs list container.
            next_is_list = False
            for nxt in lines[line_idx + 1 :]:
                s = nxt.strip()
                if not s or s.startswith("#"):
                    continue
                next_is_list = s.startswith("- ")
                break
            container: Any = [] if next_is_list else {}
            parent[key] = container
            stack.append((indent, container))
        else:
            parent[key] = _parse_scalar(rest)

    return root


def _format_yaml_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if val is None:
        return "null"
    s = str(val)
    if any(ch in s for ch in (":", "#", "{", "}", "[", "]", " ")):
        escaped = s.replace('"', '\\"')
        return f'"{escaped}"'
    return s


def build_inventory(lab: dict[str, Any]) -> str:
    network = lab.get("network", {})
    devices = lab.get("devices", {})
    stack_dev = devices.get("stack", {})
    stack_ip = stack_dev.get("ip", "192.168.100.10")
    lab_cidr = network.get("cidr", "192.168.100.0/24")

    groups: dict[str, dict[str, dict[str, Any]]] = {}
    for dev_name, dev in devices.items():
        if dev.get("enabled") is not True:
            continue
        role_type = str(dev.get("role_type", "ungrouped"))
        host_vars: dict[str, Any] = {
            "ansible_host": dev.get("ip"),
            "vm_name": dev.get("vm_name", dev_name),
        }
        if role_type == "victim_linux":
            host_vars["ansible_user"] = "vagrant"
            host_vars["ansible_ssh_private_key_file"] = "~/.ssh/straxiom-victim.key"
            host_vars["telemetry"] = dev.get("telemetry", [])
            host_vars["wazuh_agent_name"] = dev_name
            host_vars["wazuh_manager_ip"] = stack_ip
        elif role_type == "stack":
            host_vars["ansible_connection"] = "local"

        group_name = "stack_nodes" if role_type == "stack" else role_type
        groups.setdefault(group_name, {})[dev_name] = host_vars

    out = [
        "# Generated from lab/lab.yml by gen_inventory.py - do not hand-edit.",
        "all:",
        "  vars:",
        f"    stack_ip: {_format_yaml_value(stack_ip)}",
        f"    lab_cidr: {_format_yaml_value(lab_cidr)}",
        "  children:",
    ]
    for group_name, hosts in groups.items():
        out.append(f"    {group_name}:")
        out.append("      hosts:")
        for host_name, hvars in hosts.items():
            out.append(f"        {host_name}:")
            for k, v in hvars.items():
                if isinstance(v, list):
                    out.append(f"          {k}:")
                    for item in v:
                        out.append(f"            - {_format_yaml_value(item)}")
                else:
                    out.append(f"          {k}: {_format_yaml_value(v)}")
    return "\n".join(out) + "\n"


def main() -> None:
    ansible_dir = Path(__file__).resolve().parent
    lab_yml = ansible_dir.parent / "lab.yml"
    inv_yml = ansible_dir / "inventory.yml"
    lab_data = _load_lab_yaml(lab_yml)
    inv_yml.write_text(build_inventory(lab_data), encoding="utf-8", newline="\n")
    print(f"Wrote {inv_yml}")


if __name__ == "__main__":
    main()
