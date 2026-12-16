import json
import sys
from pathlib import Path
import redis
from scapy.all import IP, TCP, UDP, sniff

# 1. Ubicación relativa de la carpeta de esquemas
RAIZ_PROYECTO = Path(__file__).resolve().parent.parent
RUTA_SCHEMA = RAIZ_PROYECTO / "1_schema_json" 
sys.path.insert(0, str(RUTA_SCHEMA))

from validador import validate_event 


class CapturadorRed:
    def __init__(
        self,
        interfaz=None,
        archivo_pcap=None,
        usar_redis=True,
        host_redis="localhost",
        puerto_redis=6379,
        cola="cola_paquetes"
    ):
        self.interfaz = interfaz
        self.archivo_pcap = archivo_pcap
        self.usar_redis = usar_redis
        self.cola = cola
        self.redis = None

        if self.usar_redis:
            try:
                self.redis = redis.Redis(
                    host=host_redis,
                    port=puerto_redis,
                    decode_responses=True
                )
                self.redis.ping()
                print("[OK] Conexión con Redis establecida.")
            except redis.ConnectionError:
                print("[AVISO] Redis no está encendido. Ejecutando en modo solo consola.")
                self.usar_redis = False

    @staticmethod
    def extraer_evento(pkt):
        if IP not in pkt:
            return None

        ip = pkt[IP]
        src_port, dst_port, tcp_flags = 0, 0, 0

        if TCP in pkt:
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            tcp_flags = int(pkt[TCP].flags)
        elif UDP in pkt:
            src_port = int(pkt[UDP].sport)
            dst_port = int(pkt[UDP].dport)

        return {
            "timestamp": float(pkt.time),
            "src_ip": ip.src,
            "dst_ip": ip.dst,
            "protocol": int(ip.proto),
            "src_port": src_port,
            "dst_port": dst_port,
            "length": int(len(pkt)),
            "ttl": int(ip.ttl),
            "tcp_flags": tcp_flags
        }

    def procesar_paquete(self, pkt):
        evento = self.extraer_evento(pkt)
        if evento is None:
            return

        # Validar usando el mismo nombre importado arriba
        es_valido, errores = validate_event(evento)

        if not es_valido:
            print(f"[AVISO] Evento rechazado: {errores}")
            return

        evento_json = json.dumps(evento)

        if self.usar_redis and self.redis:
            self.redis.rpush(self.cola, evento_json)
            print(f"[OK -> REDIS] {evento['src_ip']} -> {evento['dst_ip']}")
        else:
            print(f"[OK -> CONSOLA] {evento_json}")

    def iniciar(self):
        print("[INFO] Iniciando captura de paquetes...")

        if self.archivo_pcap:
            print(f"[INFO] Leyendo archivo: {self.archivo_pcap}")
            sniff(offline=self.archivo_pcap, prn=self.procesar_paquete, store=False)
        else:
            print(f"[INFO] Escuchando red en vivo (Interfaz: {self.interfaz or 'predeterminada'})...")
            sniff(iface=self.interfaz, prn=self.procesar_paquete, store=False)

        print("[INFO] Captura finalizada.")


if __name__ == "__main__":
    # Para probar tráfico en vivo sin archivo .pcap, deja archivo_pcap=None
    capturador = CapturadorRed(
        interfaz=None,
        archivo_pcap=None,  # Pon "captura.pcap" cuando quieras leer un archivo
        usar_redis=True
    )

    try:
        capturador.iniciar()
    except KeyboardInterrupt:
        print("\n[INFO] Captura detenida por el usuario.")
    except Exception as error:
        print(f"[ERROR] {error}")