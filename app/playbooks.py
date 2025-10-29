import subprocess, shlex
def block_ip_iptables(ip):
    cmd = f"sudo iptables -I INPUT -s {ip} -j DROP"
    p = subprocess.run(shlex.split(cmd), capture_output=True, text=True)
    return {"returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr}

def unblock_ip_iptables(ip):
    cmd = f"sudo iptables -D INPUT -s {ip} -j DROP"
    p = subprocess.run(shlex.split(cmd), capture_output=True, text=True)
    return {"returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
