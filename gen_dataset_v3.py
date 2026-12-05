#!/usr/bin/env python3
"""
MP2 - Generateur de trafic etiquete, topologie de l'equipe (VLAN, coeur L3, STP)

Reutilise topologie.py et reseau.json de l'equipe : la topologie n'est pas
recopiee ici, elle est lue dans le JSON (source unique de verite).

  - serveur web  = l'hote dont "service" vaut "web" dans reseau.json (srv1)
  - serveur DNS  = l'hote dont "service" vaut "dns" (srv2)
  - clients      = tous les autres hotes (sauf ceux de EXCLUS)

Classes : http, dns, icmp, ssh, iperf_tcp, iperf_udp (+ "gap" entre scenarios).

Lancement :
  Terminal 1 : sudo mn -c
               source ~/ryu-env/bin/activate
               cd ~/SDN/control && ryu-manager L2.py L3.py moniteur.py
  Terminal 2 : sudo modprobe 8021q
               sudo python3 gen_dataset_v3.py --topo ~/SDN/topology 3 60
"""
import argparse
import importlib.util
import os
import random
import sys
import time

LABEL_FILE = "/tmp/mp2_label"
SSH_KEY = "/tmp/mp2_ssh/id_mp2"
GAP = 20                    # > idle_timeout du moniteur (15 s)
EXCLUS = {"test1"}          # hotes qui ne generent pas de trafic
WEIGHT = {"icmp": 2, "iperf_tcp": 2, "iperf_udp": 2}
SSH_OPTS = ("-i %s -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            "-o BatchMode=yes -o ConnectTimeout=3 -o LogLevel=ERROR" % SSH_KEY)


def info(msg):
    print(msg, flush=True)


def set_label(label):
    tmp = LABEL_FILE + ".tmp"
    if os.path.exists(tmp):
        os.remove(tmp)
    with open(tmp, "w") as f:
        f.write(label)
    os.chmod(tmp, 0o644)
    os.replace(tmp, LABEL_FILE)
    info("*** [%s] label = %s" % (time.strftime("%H:%M:%S"), label))


def charger_topologie(dossier):
    chemin = os.path.join(dossier, "topologie.py")
    spec = importlib.util.spec_from_file_location("topologie_equipe", chemin)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    cfg = mod.charger_config(os.path.join(dossier, "reseau.json"))
    erreurs = mod.verifier_config(cfg)
    if erreurs:
        sys.exit("reseau.json invalide :\n  - " + "\n  - ".join(erreurs))
    return mod, cfg


def attendre_convergence(net, clients, web, delai=120):
    """STP doit mettre les ports en FORWARD avant que le trafic passe."""
    info("*** Attente de la convergence STP (max %d s)" % delai)
    debut = time.time()
    while time.time() - debut < delai:
        ok = sum(1 for c in clients if "1 received" in c.cmd("ping -c 1 -W 1 %s" % web))
        if ok == len(clients):
            info("*** Reseau pret apres %d s" % (time.time() - debut))
            return
        time.sleep(2)
    sys.exit("Le reseau n'a pas converge : Ryu (L2.py L3.py moniteur.py) tourne-t-il ?")


def disable_offload(net):
    """Sans cela, les interfaces virtuelles regroupent plusieurs paquets en un
    bloc de plus de 1500 octets et faussent packet_count et avg_pkt_size."""
    info("*** Desactivation des offloads (ethtool)")
    for node in net.hosts + net.switches:
        noms = set()
        for intf in node.intfList():
            if intf.name != "lo":
                noms.add(intf.name)
                noms.add(intf.name.split(".")[0])   # interface parente d'un VLAN
        for n in noms:
            node.cmd("ethtool -K %s tso off gso off gro off tx off >/dev/null 2>&1" % n)


def start_servers(web, dns, ip_web, ip_dns):
    info("*** Demarrage des serveurs (%s, %s)" % (web.name, dns.name))
    web.cmd("mkdir -p /tmp/mp2_www && cd /tmp/mp2_www && echo '<h1>MP2</h1>' > index.html"
            " && head -c 200000 /dev/urandom > medium.bin"
            " && head -c 2000000 /dev/urandom > big.bin")
    web.cmd("cd /tmp/mp2_www && python3 -m http.server 80 > /dev/null 2>&1 &")
    web.cmd("iperf -s -D > /dev/null 2>&1")
    web.cmd("iperf -s -u -p 5002 -D > /dev/null 2>&1")
    web.cmd("mkdir -p /tmp/mp2_ssh && chmod 700 /tmp/mp2_ssh && "
            "[ -f %s ] || ssh-keygen -q -t ed25519 -N '' -f %s" % (SSH_KEY, SSH_KEY))
    web.cmd("cp %s.pub /tmp/mp2_ssh/authorized_keys && chmod 600 /tmp/mp2_ssh/authorized_keys"
            % SSH_KEY)
    web.cmd("mkdir -p /run/sshd && /usr/sbin/sshd -o PidFile=/tmp/mp2_sshd.pid "
            "-o AuthorizedKeysFile=/tmp/mp2_ssh/authorized_keys "
            "-o PermitRootLogin=prohibit-password -o PasswordAuthentication=no "
            "-o ListenAddress=" + ip_web)
    dns.cmd("dnsmasq --conf-file=/dev/null --no-resolv --no-hosts "
            "--address=/mp2.local/" + ip_web + " --listen-address=" + ip_dns +
            " --bind-interfaces --pid-file=/tmp/mp2_dnsmasq.pid")
    time.sleep(2)


def stop_servers(web, dns):
    web.cmd("pkill -f 'http.server 80'; pkill -f 'iperf -s'; "
            "kill $(cat /tmp/mp2_sshd.pid) 2>/dev/null")
    dns.cmd("kill $(cat /tmp/mp2_dnsmasq.pid) 2>/dev/null")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("tours", type=int, nargs="?", default=3)
    ap.add_argument("duree", type=int, nargs="?", default=60)
    ap.add_argument("--topo", default=os.path.expanduser("~/SDN/topology"),
                    help="dossier contenant topologie.py et reseau.json")
    args = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("A lancer avec sudo.")

    mod, cfg = charger_topologie(args.topo)
    hotes = cfg["hotes"]
    nom_web = next(n for n, h in hotes.items() if h.get("service") == "web")
    nom_dns = next(n for n, h in hotes.items() if h.get("service") == "dns")
    ip_web, ip_dns = hotes[nom_web]["ip"], hotes[nom_dns]["ip"]
    noms_clients = [n for n, h in hotes.items()
                    if not h.get("service") and n not in EXCLUS]
    cibles_ping = [h["ip"] for n, h in hotes.items() if n not in EXCLUS]

    from mininet.log import setLogLevel
    setLogLevel("info")
    set_label("gap")
    net = mod.construire_reseau(cfg, avec_nat=False)
    web, dns = net.get(nom_web), net.get(nom_dns)
    clients = [net.get(n) for n in noms_clients]
    info("*** Serveurs : web=%s (%s), dns=%s (%s) ; clients : %s"
         % (nom_web, ip_web, nom_dns, ip_dns, ", ".join(noms_clients)))

    def http(c):
        page = random.choice(["index.html", "medium.bin", "big.bin"])
        c.cmd("curl -s -o /dev/null --max-time 10 http://%s/%s" % (ip_web, page))

    def dns_q(c):
        for _ in range(random.randint(1, 5)):
            c.cmd("dig @%s +short +time=2 +tries=1 host%d.mp2.local"
                  % (ip_dns, random.randint(1, 9999)))

    def icmp(c):
        dst = random.choice([t for t in cibles_ping if t != c.IP()])
        c.cmd("ping -c %d -i 0.2 -s %d %s" % (random.randint(3, 15),
                                              random.choice([56, 512, 1000]), dst))

    def ssh(c):
        action = random.choice(["cmd", "interactive", "transfer"])
        if action == "cmd":
            remote = random.choice(["ls -la /etc", "uname -a; uptime", "cat /etc/os-release",
                                    "ps aux | head -20", "df -h"])
        elif action == "interactive":
            remote = "for i in $(seq %d); do date; sleep 0.%d; done" % (
                random.randint(3, 15), random.randint(2, 9))
        else:
            remote = "cat /tmp/mp2_www/%s" % random.choice(["medium.bin", "big.bin"])
        c.cmd("ssh %s root@%s '%s' > /dev/null 2>&1" % (SSH_OPTS, ip_web, remote))

    def iperf_tcp(c):
        c.cmd("iperf -c %s -t %d > /dev/null 2>&1" % (ip_web, random.randint(2, 8)))

    def iperf_udp(c):
        c.cmd("iperf -c %s -u -p 5002 -b %dM -t %d > /dev/null 2>&1"
              % (ip_web, random.choice([1, 5, 10, 20]), random.randint(2, 8)))

    scenarios = {"http": http, "dns": dns_q, "icmp": icmp, "ssh": ssh,
                 "iperf_tcp": iperf_tcp, "iperf_udp": iperf_udp}
    try:
        attendre_convergence(net, clients, ip_web)
        disable_offload(net)
        start_servers(web, dns, ip_web, ip_dns)
        for r in range(1, args.tours + 1):
            ordre = list(scenarios)
            random.shuffle(ordre)
            for nom in ordre:
                d = args.duree * WEIGHT.get(nom, 1)
                info("*** Tour %d/%d - scenario %s (%d s)" % (r, args.tours, nom, d))
                set_label(nom)
                fin = time.time() + d
                while time.time() < fin:
                    scenarios[nom](random.choice(clients))
                    time.sleep(random.uniform(0.2, 2))
                set_label("gap")
                time.sleep(GAP)
        info("*** Generation terminee. Dataset : ~/dataset/flows.csv (cote utilisateur de Ryu)")
    finally:
        set_label("unknown")
        stop_servers(web, dns)
        net.stop()


if __name__ == "__main__":
    main()
