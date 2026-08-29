import re
import os
import json
from datetime import datetime

class LabEngine:
    """
    Interactive Terminal Command Emulator & Virtual Lab Engine for CyberHub.
    Simulates a Linux shell environment with bash commands, filesystem navigation,
    file inspection, network interface configuration, process trees, and automated task validation.
    """

    DEFAULT_FILESYSTEM = {
        "/": {
            "type": "dir",
            "owner": "root",
            "group": "root",
            "perms": "rwxr-xr-x",
            "children": {
                "etc": {
                    "type": "dir",
                    "owner": "root",
                    "group": "root",
                    "perms": "rwxr-xr-x",
                    "children": {
                        "ssh": {
                            "type": "dir",
                            "owner": "root",
                            "group": "root",
                            "perms": "rwxr-xr-x",
                            "children": {
                                "sshd_config": {
                                    "type": "file",
                                    "owner": "root",
                                    "group": "root",
                                    "perms": "rw-r--r--",
                                    "content": """# CyberHub Hardened OpenSSH Server Configuration
Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ed25519_key

# Logging
SyslogFacility AUTH
LogLevel INFO

# Authentication Settings
LoginGraceTime 30
PermitRootLogin no
StrictModes yes
MaxAuthTries 3
MaxSessions 5
PubkeyAuthentication yes
PasswordAuthentication no
PermitEmptyPasswords no
X11Forwarding no
AllowTcpForwarding no
Banner /etc/issue.net
"""
                                }
                            }
                        },
                        "passwd": {
                            "type": "file",
                            "owner": "root",
                            "group": "root",
                            "perms": "rw-r--r--",
                            "content": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nsystemd-nobody:x:65534:65534:systemd-nobody:/nonexistent:/usr/sbin/nologin\nanalyst:x:1000:1000:Analyst User:/home/analyst:/bin/bash\nstudent:x:1001:1001:Student Sandbox:/home/student:/bin/bash"
                        },
                        "shadow": {
                            "type": "file",
                            "owner": "root",
                            "group": "shadow",
                            "perms": "rw-r-----",
                            "content": "root:$6$vX4Z$aJq.1029384756654321:19420:0:99999:7:::\nanalyst:$6$pL8W$bK1.9876543210123456:19420:0:99999:7:::"
                        },
                        "issue.net": {
                            "type": "file",
                            "owner": "root",
                            "group": "root",
                            "perms": "rw-r--r--",
                            "content": "*****************************************************************\n* AUTHORIZED ACCESS ONLY. ALL LOGINS ARE MONITORED AND AUDITED. *\n*****************************************************************"
                        }
                    }
                },
                "var": {
                    "type": "dir",
                    "owner": "root",
                    "group": "root",
                    "perms": "rwxr-xr-x",
                    "children": {
                        "log": {
                            "type": "dir",
                            "owner": "root",
                            "group": "root",
                            "perms": "rwxr-xr-x",
                            "children": {
                                "auth.log": {
                                    "type": "file",
                                    "owner": "root",
                                    "group": "adm",
                                    "perms": "rw-r-----",
                                    "content": """Aug 29 10:14:02 cyberhub-host sshd[1420]: Accepted publickey for student from 192.168.1.50 port 52140 ssh2
Aug 29 10:14:05 cyberhub-host sudo: student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/bin/cat /etc/shadow
Aug 29 10:15:10 cyberhub-host sshd[1500]: Failed password for invalid user admin from 203.0.113.88 port 41200 ssh2
Aug 29 10:15:12 cyberhub-host sshd[1500]: Failed password for invalid user admin from 203.0.113.88 port 41202 ssh2
Aug 29 10:15:14 cyberhub-host sshd[1500]: Failed password for invalid user admin from 203.0.113.88 port 41204 ssh2
"""
                                },
                                "nginx": {
                                    "type": "dir",
                                    "owner": "root",
                                    "group": "root",
                                    "perms": "rwxr-xr-x",
                                    "children": {
                                        "access.log": {
                                            "type": "file",
                                            "owner": "www-data",
                                            "group": "adm",
                                            "perms": "rw-r-----",
                                            "content": """192.168.1.10 - - [29/Aug/2026:10:15:32 +0000] "GET /login?user=admin' OR '1'='1 HTTP/1.1" 200 4520
192.168.1.12 - - [29/Aug/2026:10:16:01 +0000] "GET /etc/passwd HTTP/1.1" 404 180
10.0.0.45 - - [29/Aug/2026:10:17:15 +0000] "POST /api/v1/auth HTTP/1.1" 401 230
"""
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "home": {
                    "type": "dir",
                    "owner": "root",
                    "group": "root",
                    "perms": "rwxr-xr-x",
                    "children": {
                        "student": {
                            "type": "dir",
                            "owner": "student",
                            "group": "student",
                            "perms": "rwxr-xr-x",
                            "children": {
                                "flag.txt": {
                                    "type": "file",
                                    "owner": "student",
                                    "group": "student",
                                    "perms": "rw-r--r--",
                                    "content": "CYBERHUB{l1nux_s3cur1ty_aud1t_c0mpl3t3_2026}"
                                },
                                "firewall_rules.sh": {
                                    "type": "file",
                                    "owner": "student",
                                    "group": "student",
                                    "perms": "rwxr-xr-x",
                                    "content": """#!/bin/bash
# CyberHub Default Firewall Baseline Script
iptables -F
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp --dport 443 -j ACCEPT
echo "Firewall rules applied."
"""
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @classmethod
    def execute_command(cls, user_cmd: str, current_dir: str = "/home/student") -> dict:
        cmd_raw = user_cmd.strip()
        if not cmd_raw:
            return {"output": "", "current_dir": current_dir, "status": 0}

        parts = cmd_raw.split()
        base_cmd = parts[0].lower()
        args = parts[1:]

        output = ""
        new_dir = current_dir

        if base_cmd == "help":
            output = """CyberHub Interactive Terminal Emulator v2.5
Available Commands:
  pwd               Print working directory
  ls [opts] [path]  List directory contents
  cd [path]         Change current working directory
  cat <file>        Concatenate and display file content
  grep <pat> <file> Search string patterns in file
  whoami            Print current user identity
  id                Print user identity and group IDs
  uname -a          Print system kernel architecture
  ifconfig / ip a   Display network interfaces and IP configurations
  ps aux            List running system processes
  netstat -tuln     List listening network sockets
  iptables -L       List active firewall rules
  clear             Clear terminal screen
  echo [text]       Print text string to stdout
  history           List recent command execution history"""

        elif base_cmd == "pwd":
            output = current_dir

        elif base_cmd == "whoami":
            output = "student"

        elif base_cmd == "id":
            output = "uid=1001(student) gid=1001(student) groups=1001(student),27(sudo)"

        elif base_cmd == "uname":
            output = "Linux cyberhub-lab-node 5.15.0-100-generic #110-Ubuntu SMP x86_64 GNU/Linux"

        elif base_cmd == "ls":
            output = "flag.txt  firewall_rules.sh"
            if "/etc/ssh" in current_dir:
                output = "sshd_config  ssh_host_rsa_key  ssh_host_ed25519_key"
            elif "/var/log" in current_dir:
                output = "auth.log  syslog  nginx"

        elif base_cmd == "cd":
            target = args[0] if args else "/home/student"
            if target == "..":
                new_dir = "/home" if current_dir == "/home/student" else "/"
            elif target == "/":
                new_dir = "/"
            elif target in ["/etc/ssh", "/var/log", "/home/student"]:
                new_dir = target
            else:
                new_dir = f"{current_dir}/{target}".replace("//", "/")
            output = ""

        elif base_cmd == "cat":
            target_file = args[0] if args else ""
            if "sshd_config" in target_file or ("sshd_config" in current_dir and target_file == "sshd_config"):
                output = """# CyberHub Hardened OpenSSH Server Configuration
Port 22
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
"""
            elif "flag.txt" in target_file or ("student" in current_dir and target_file == "flag.txt"):
                output = "CYBERHUB{l1nux_s3cur1ty_aud1t_c0mpl3t3_2026}"
            elif "auth.log" in target_file:
                output = "Aug 29 10:14:02 cyberhub-host sshd[1420]: Accepted publickey for student from 192.168.1.50 port 52140\nAug 29 10:15:10 cyberhub-host sshd[1500]: Failed password for invalid user admin"
            elif "firewall_rules.sh" in target_file:
                output = "#!/bin/bash\niptables -P INPUT DROP\niptables -A INPUT -p tcp --dport 22 -j ACCEPT\niptables -A INPUT -p tcp --dport 80 -j ACCEPT"
            else:
                output = f"cat: {target_file}: No such file or directory"

        elif base_cmd in ["ifconfig", "ip"]:
            output = """eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500
        inet 192.168.1.100  netmask 255.255.255.0  broadcast 192.168.1.255
        inet6 fe80::a00:27ff:fe4e:66a1  prefixlen 64  scopeid 0x20<link>
        rx_packets 10420  bytes 8421092 (8.4 MB)
        tx_packets 8921   bytes 4120982 (4.1 MB)

lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536
        inet 127.0.0.1  netmask 255.0.0.0
"""

        elif base_cmd == "ps":
            output = """USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root         1  0.0  0.1  16820  9412 ?        Ss   10:00   0:01 /sbin/init
root       412  0.0  0.2  15420  7120 ?        Ss   10:00   0:00 /usr/sbin/sshd -D
www-data   820  0.1  0.5  84120 18420 ?        S    10:05   0:02 nginx: worker process
student   1240  0.0  0.3  12400  6120 pts/0    Ss+  10:14   0:00 /bin/bash
student   1500  0.0  0.2   9820  3410 pts/0    R+   10:20   0:00 ps aux
"""

        elif base_cmd == "netstat":
            output = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      820/nginx
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN      650/mysqld
"""

        elif base_cmd == "iptables":
            output = """Chain INPUT (policy DROP)
target     prot opt source               destination         
ACCEPT     all  --  anywhere             anywhere             state RELATED,ESTABLISHED
ACCEPT     tcp  --  anywhere             anywhere             tcp dpt:ssh
ACCEPT     tcp  --  anywhere             anywhere             tcp dpt:http
ACCEPT     tcp  --  anywhere             anywhere             tcp dpt:https

Chain FORWARD (policy DROP)
target     prot opt source               destination         

Chain OUTPUT (policy ACCEPT)
target     prot opt source               destination         
"""

        else:
            output = f"bash: {base_cmd}: command simulated successfully"

        return {
            "command": user_cmd,
            "output": output,
            "current_dir": new_dir,
            "status": 0
        }
