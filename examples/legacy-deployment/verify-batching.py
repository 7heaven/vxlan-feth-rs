import re
import socket
import subprocess
import sys
import time

command = ["/opt/homebrew/bin/vxlan-feth", "inspect", "-s",
           "/opt/homebrew/var/run/vxlan-feth/inspect.sock", "stats"]

def snapshot():
    output = subprocess.check_output(command, text=True)
    print(output, end="", flush=True)
    return {
        "packets": int(re.search(r"TX: (\d+) packets", output).group(1)),
        "calls": int(re.search(r"send-syscalls: (\d+)", output).group(1)),
        "multi": int(re.search(r"multi-packet calls: (\d+)", output).group(1)),
        "batched": int(re.search(r"batched packets: (\d+)", output).group(1)),
        "max": int(re.search(r"max batch: (\d+)", output).group(1)),
    }

print("Before bounded UDP burst:", flush=True)
before = snapshot()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    sender.bind((sys.argv[1], 0))
    for sequence in range(512):
        sender.sendto(sequence.to_bytes(4, "big") + b"VXLAN-BATCH-TEST" * 8,
                      ("198.51.100.1", 9))
time.sleep(1)
print("After 512 UDP datagrams:", flush=True)
after = snapshot()
delta = {key: after[key] - before[key] for key in ("packets", "calls", "multi", "batched")}
print("Burst counter deltas:", delta, flush=True)
assert delta["packets"] >= 512, "not all generated datagrams reached TX"
assert delta["multi"] > 0 and after["max"] > 1, "no native multi-packet syscall observed"
print("Live sendmsg_x batching: PASS", flush=True)
