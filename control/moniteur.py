"""
moniteur.py - Mesure des flux pour le dataset et le ML (partie data, MP2)

A lancer avec l'infrastructure de l'equipe :
    ryu-manager L2.py L3.py moniteur.py

Pipeline OpenFlow (une table par responsabilite) :
    Table 0 : SECURITE      (firewall)        -> goto table 1
    Table 1 : MESURE        (ce module)       -> goto table 2
    Table 2 : ACHEMINEMENT  (L2.py / L3.py)

Ce module n'achemine RIEN : il ne fait que compter.
  - Table 1, priorite 0  : tout le reste            -> goto table 2
  - Table 1, priorite 1  : IPv4 inconnu             -> copie au controleur + goto table 2
  - Table 1, priorite 10 : un flux IPv4 (5 champs)  -> goto table 2   (compteurs)
Le paquet continue donc toujours son chemin normalement ; le controleur recoit
seulement une copie (tronquee) du 1er paquet de chaque flux, pour creer la
regle de comptage. Ce 1er paquet est ajoute a la main aux compteurs (sinon un
flux d'un seul paquet, comme une requete DNS, serait compte a 0).

Sortie : ~/dataset/flows.csv, meme format que la v2 (14 colonnes), donc le meme
notebook de nettoyage fonctionne. L'etiquette d'un flux est celle lue dans
/tmp/mp2_label au moment ou le flux COMMENCE (et non au moment de la mesure).
"""
import csv
import os
import time

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import (CONFIG_DISPATCHER, MAIN_DISPATCHER,
                                    DEAD_DISPATCHER, set_ev_cls)
from ryu.lib import hub
from ryu.lib.packet import packet, ether_types, ipv4, tcp, udp
from ryu.ofproto import ofproto_v1_3

TABLE_MESURE = 1
TABLE_SUIVANTE = 2          # table d'acheminement (L2.py / L3.py)

COOKIE_MESURE = 0x40        # regles de ce module (le firewall utilise 0x10, L2/L3 0x2x/0x3x)
COOKIE_MASQUE = 0xffffffffffffffff

PRIO_DEFAUT, PRIO_INCONNU, PRIO_FLUX = 0, 1, 10
INTERVALLE = 5              # s entre deux collectes
IDLE_TIMEOUT = 15           # une regle disparait apres 15 s sans trafic
HARD_TIMEOUT = 20           # et au plus tard apres 20 s (flux longs decoupes en fenetres)
TAILLE_COPIE = 128          # octets du 1er paquet envoyes au controleur (en-tetes suffisent)

LABEL_FILE = "/tmp/mp2_label"
CSV_DIR = os.path.expanduser("~/dataset")
CSV_FILE = os.path.join(CSV_DIR, "flows.csv")
COLUMNS = ["timestamp", "dpid", "ipv4_src", "ipv4_dst", "ip_proto",
           "src_port", "dst_port", "duration_sec", "packet_count",
           "byte_count", "pkt_rate", "byte_rate", "avg_pkt_size", "label"]


def lire_label():
    try:
        with open(LABEL_FILE) as f:
            return f.read().strip() or "unknown"
    except OSError:
        return "unknown"


class Moniteur(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths = {}
        # (dpid, cle) -> {"label", "pkts", "octets"} pour l'instance de regle en cours
        # pkts/octets = paquets vus par le controleur avant que la regle compte
        self.flux = {}
        self.prec = {}       # (dpid, cle) -> (duree, paquets, octets) a la collecte precedente
        os.makedirs(CSV_DIR, exist_ok=True)
        hub.spawn(self._collecte)
        self.logger.info("[MESURE] actif : table %d -> table %d, sortie %s",
                         TABLE_MESURE, TABLE_SUIVANTE, CSV_FILE)

    # ------------------------------------------------------------------
    # Switches
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _etat(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER:
            self.datapaths.pop(dp.id, None)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def _connexion(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        suite = parser.OFPInstructionGotoTable(TABLE_SUIVANTE)
        # Tout ce qui n'est pas IPv4 (ARP...) passe sans mesure
        self._regle(dp, PRIO_DEFAUT, parser.OFPMatch(), [suite])
        # IPv4 sans regle de flux : copie du debut du paquet au controleur, et on continue
        copie = parser.OFPActionOutput(ofp.OFPP_CONTROLLER, TAILLE_COPIE)
        self._regle(dp, PRIO_INCONNU, parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP),
                    [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [copie]), suite])

    def _regle(self, dp, prio, match, inst, idle=0, hard=0, flags=0):
        parser = dp.ofproto_parser
        dp.send_msg(parser.OFPFlowMod(datapath=dp, table_id=TABLE_MESURE,
                                      cookie=COOKIE_MESURE, priority=prio, match=match,
                                      instructions=inst, idle_timeout=idle,
                                      hard_timeout=hard, flags=flags))

    # ------------------------------------------------------------------
    # Nouveau flux : copie du 1er paquet envoyee par la table de mesure
    # ------------------------------------------------------------------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _paquet(self, ev):
        msg = ev.msg
        if msg.table_id != TABLE_MESURE:
            return                      # paquet destine a L2/L3, pas a nous
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        pkt = packet.Packet(msg.data)
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            return
        t, u = pkt.get_protocol(tcp.tcp), pkt.get_protocol(udp.udp)
        sport, dport = (t.src_port, t.dst_port) if t else (u.src_port, u.dst_port) if u else (0, 0)
        cle = (ip.src, ip.dst, ip.proto, sport, dport)
        k = (dp.id, cle)

        if k in self.flux:
            # Paquet arrive avant que la regle soit active : on le compte aussi
            self.flux[k]["pkts"] += 1
            self.flux[k]["octets"] += msg.total_len
            return

        self.flux[k] = {"label": lire_label(), "pkts": 1, "octets": msg.total_len}
        champs = dict(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=ip.src,
                      ipv4_dst=ip.dst, ip_proto=ip.proto)
        if t:
            champs.update(tcp_src=sport, tcp_dst=dport)
        elif u:
            champs.update(udp_src=sport, udp_dst=dport)
        self._regle(dp, PRIO_FLUX, parser.OFPMatch(**champs),
                    [parser.OFPInstructionGotoTable(TABLE_SUIVANTE)],
                    idle=IDLE_TIMEOUT, hard=HARD_TIMEOUT, flags=ofp.OFPFF_SEND_FLOW_REM)

    # ------------------------------------------------------------------
    # Mesures
    # ------------------------------------------------------------------
    @staticmethod
    def _cle(m):
        return (m.get("ipv4_src"), m.get("ipv4_dst"), m.get("ip_proto"),
                m.get("tcp_src", m.get("udp_src", 0)), m.get("tcp_dst", m.get("udp_dst", 0)))

    def _ligne(self, dpid, m, duree, paquets, octets, maintenant):
        k = (dpid, self._cle(m))
        info = self.flux.get(k, {"label": "unknown", "pkts": 0, "octets": 0})
        p, o = paquets + info["pkts"], octets + info["octets"]
        d_old, p_old, o_old = self.prec.get(k, (-1, 0, 0))
        if duree < d_old or p < p_old:
            p_old, o_old = 0, 0
        self.prec[k] = (duree, p, o)
        src, dst, proto, sport, dport = k[1]
        return [maintenant, dpid, src, dst, proto, sport, dport, duree, p, o,
                round((p - p_old) / INTERVALLE, 2), round((o - o_old) / INTERVALLE, 2),
                round(o / p, 2) if p else 0, info["label"]]

    def _ecrire(self, lignes):
        if not lignes:
            return
        nouveau = not os.path.exists(CSV_FILE)
        with open(CSV_FILE, "a", newline="") as f:
            w = csv.writer(f)
            if nouveau:
                w.writerow(COLUMNS)
            w.writerows(lignes)

    def _collecte(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser, ofp = dp.ofproto_parser, dp.ofproto
                dp.send_msg(parser.OFPFlowStatsRequest(
                    dp, table_id=TABLE_MESURE, out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY,
                    cookie=COOKIE_MESURE, cookie_mask=COOKIE_MASQUE))
            hub.sleep(INTERVALLE)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _stats(self, ev):
        dpid = ev.msg.datapath.id
        maintenant = time.strftime("%Y-%m-%d %H:%M:%S")
        lignes = [self._ligne(dpid, st.match, st.duration_sec, st.packet_count,
                              st.byte_count, maintenant)
                  for st in ev.msg.body if st.priority == PRIO_FLUX]
        self._ecrire(lignes)
        if lignes:
            self.logger.info("[MESURE] dpid %s : %d flux", dpid, len(lignes))

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _fin_flux(self, ev):
        """Regle expiree : derniere mesure exacte du flux, puis oubli."""
        msg = ev.msg
        if msg.table_id != TABLE_MESURE or msg.priority != PRIO_FLUX:
            return
        dpid = msg.datapath.id
        maintenant = time.strftime("%Y-%m-%d %H:%M:%S")
        self._ecrire([self._ligne(dpid, msg.match, msg.duration_sec, msg.packet_count,
                                  msg.byte_count, maintenant)])
        k = (dpid, self._cle(msg.match))
        self.flux.pop(k, None)
        self.prec.pop(k, None)
