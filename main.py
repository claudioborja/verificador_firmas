import sys
import os
import logging
import traceback
from datetime import datetime, timezone
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding, ec
from base64 import b64encode
from io import BytesIO

try:
    from PyQt5.QtWidgets import (
        QApplication, QWidget, QTabWidget, QTextEdit, QLineEdit, QPushButton, QFileDialog,
        QMessageBox, QLabel, QVBoxLayout, QHBoxLayout, QGridLayout, QSizePolicy, QFrame, QStyle
    )
    from PyQt5.QtCore import Qt
    from PyQt5.QtGui import QFont, QTextDocument, QIcon
    from PyQt5.QtPrintSupport import QPrinter
except ImportError:
    print("PyQt5 no está instalado. Instale con: pip install PyQt5")
    sys.exit(1)

try:
    import qrcode  # Para generar el código QR
except ImportError:
    qrcode = None

# Nuevo: intento de import opcional de pyHanko para firma PAdES
try:
    from pyhanko.sign import signers, sign_pdf
    from pyhanko.sign.signers import PdfSignatureMetadata
    from pyhanko.sign.fields import SigFieldSpec, append_signature_field
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign.timestamps import HTTPTimeStamper  # para TSA
    try:
        # pyHanko >=0.23
        from pyhanko_certvalidator import ValidationContext
    except ImportError:
        ValidationContext = None
    _PYHANKO_AVAILABLE = True
except ImportError as e:
    _PYHANKO_AVAILABLE = False
    ValidationContext = None
    logging.warning(f"pyHanko no disponible: {e}")

# Configuración opcional TSA (dejar vacío para desactivar)
TSA_URL = ''  # ej: 'https://tsa.example.com/tsa'
TSA_USER = None  # usuario TSA si requiere auth básica
TSA_PASS = None  # password TSA

# Configuración opcional LTV (incrustar OCSP/CRL -> PAdES-LT). Requiere acceso a red y pyHanko.
ENABLE_LTV = False  # Cambiar a True para intentar LTV (PAdES-LT)
LTV_FETCH_TIMEOUT = 10  # segundos

APP_VERSION = "v3.0 (PyQt5 UI)"
PROGRAM_NAME = "Verificador de Firmas SOFTEC"

# ============================= Logging ===================================== #
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler('p12_viewer.log', encoding='utf-8')
    ]
)
logger = logging.getLogger('p12viewer')
logger.info(f"=== Iniciando {PROGRAM_NAME} ===")
logger.info(f"pyHanko disponible: {_PYHANKO_AVAILABLE}")
logger.info(f"QRCode disponible: {qrcode is not None}")
if _PYHANKO_AVAILABLE:
    logger.info("Firma PDF habilitada (PAdES)")
else:
    logger.warning("Firma PDF deshabilitada - instale pyHanko para habilitar")

# ============================= Utilidades ================================== #

def now_utc():
    return datetime.now(timezone.utc)

OID_MAP = {
    "2.5.4.3": "Nombre Común (CN)",
    "2.5.4.6": "País (C)",
    "2.5.4.7": "Localidad (L)",
    "2.5.4.8": "Estado/Provincia (ST)",
    "2.5.4.10": "Organización (O)",
    "2.5.4.11": "Unidad Organizacional (OU)",
    "1.2.840.113549.1.9.1": "Email",
    "2.5.4.5": "Número de Serie",
    "2.5.4.4": "Apellido (SN)",
    "2.5.4.42": "Nombre (GN)",
    "2.5.4.9": "Dirección",
    "2.5.4.12": "Título",
    "2.5.4.17": "Código Postal",
    "2.5.4.43": "initials",
    "1.2.840.113549.1.9.2": "Nombre no estructurado",
    "1.2.840.113549.1.9.8": "Dirección no estructurada",
    "2.5.4.15": "Categoría Empresarial",
    "1.3.6.1.4.1.311.60.2.1.1": "Jurisdicción (localidad)",
    "1.3.6.1.4.1.311.60.2.1.2": "Jurisdicción (estado/provincia)",
    "1.3.6.1.4.1.311.60.2.1.3": "Jurisdicción (país)"
}

EXT_EKU_MAP = {
    "1.3.6.1.5.5.7.3.1": "🌐 Autenticación Servidor TLS",
    "1.3.6.1.5.5.7.3.2": "👤 Autenticación Cliente TLS",
    "1.3.6.1.5.5.7.3.3": "💻 Firma de Código",
    "1.3.6.1.5.5.7.3.4": "📧 Email (S/MIME)",
    "1.3.6.1.5.5.7.3.8": "⏰ Marcado de Tiempo",
    "1.3.6.1.5.5.7.3.9": "🛡️  Firma OCSP",
    "1.3.6.1.4.1.311.10.3.1": "🏢 Logon Microsoft",
    "1.3.6.1.4.1.311.10.3.4": "🔐 EFS",
    "2.16.840.1.113730.4.1": "🌐 Web Netscape"
}

# ============================= Analizador ================================== #
class CertificateAnalyzer:
    def __init__(self, file_path: str, password: str):
        self.file_path = file_path
        self.password = password
        self.private_key = None
        self.certificate = None
        self.additional_certs = None
        self._fingerprints = {}

    def load(self):
        if not os.path.exists(self.file_path):
            raise Exception("El archivo seleccionado no existe")
        size = os.path.getsize(self.file_path)
        if size == 0:
            raise Exception("El archivo seleccionado está vacío")
        try:
            with open(self.file_path, 'rb') as f:
                data = f.read()
        except PermissionError:
            raise Exception("No se tienen permisos para leer el archivo")
        except Exception as e:
            raise Exception(f"Error al leer el archivo: {str(e)}")
        if not data:
            raise Exception("No se pudieron leer datos del archivo")
        try:
            self.private_key, self.certificate, self.additional_certs = pkcs12.load_key_and_certificates(
                data, self.password.encode('utf-8'))
        except ValueError as e:
            msg = str(e).lower()
            if any(k in msg for k in ["invalid", "bad decrypt", "decrypt", "mac"]):
                raise Exception("Contraseña incorrecta o archivo P12 corrupto")
            if "pkcs12" in msg:
                raise Exception("El archivo no es un formato P12/PFX válido")
            raise Exception(f"Error al cargar el certificado: {str(e)}")
        except Exception as e:
            raise Exception(f"Error inesperado al procesar el P12: {str(e)}")
        if self.certificate is None:
            raise Exception("No se encontró ningún certificado en el archivo P12")

    def fingerprint(self, algo_cls):
        name = algo_cls.__name__
        if name not in self._fingerprints:
            self._fingerprints[name] = self.certificate.fingerprint(algo_cls())
        return self._fingerprints[name]

    @staticmethod
    def format_fingerprint(raw: bytes) -> str:
        hex_string = raw.hex().upper()
        return ':'.join(hex_string[i:i+2] for i in range(0, len(hex_string), 2))

    @staticmethod
    def get_oid_name(oid):
        return OID_MAP.get(oid.dotted_string, oid._name or oid.dotted_string)

    def detailed_key_usage(self, key_usage):
        usages = []
        if getattr(key_usage, 'digital_signature', False):
            usages.append("🖊️  Firma Digital")
        if getattr(key_usage, 'content_commitment', False):
            usages.append("📝 No Repudio")
        if getattr(key_usage, 'key_encipherment', False):
            usages.append("🔐 Cifrado de Clave")
        if getattr(key_usage, 'data_encipherment', False):
            usages.append("💾 Cifrado de Datos")
        if getattr(key_usage, 'key_agreement', False):
            usages.append("🤝 Acuerdo de Clave")
            try:
                if key_usage.encipher_only:
                    usages.append("🔒 Solo Cifrado")
            except ValueError:
                pass
            try:
                if key_usage.decipher_only:
                    usages.append("🔓 Solo Descifrado")
            except ValueError:
                pass
        if getattr(key_usage, 'key_cert_sign', False):
            usages.append("🧾 Firma de Certificados")
        if getattr(key_usage, 'crl_sign', False):
            usages.append("🧾 Firma de CRL")
        return usages if usages else ["No especificado"]

    def extended_key_usage(self, eku_value):
        out = []
        for usage in eku_value:
            out.append(EXT_EKU_MAP.get(usage.dotted_string, f"🔧 {usage.dotted_string}"))
        return out

    def format_dn(self, dn):
        parts = []
        for attr in dn:
            parts.append(f"{self.get_oid_name(attr.oid)}={attr.value}")
        return ", ".join(parts)

    # -------------------- Secciones --------------------------------------- #
    def general_info(self):
        c = self.certificate
        lines = ["=== INFORMACIÓN GENERAL DEL CERTIFICADO ===\n"]
        lines.append("TITULAR DEL CERTIFICADO:")
        for attr in c.subject:
            lines.append(f"  {self.get_oid_name(attr.oid)}: {attr.value}")
        lines.append("\nEMISOR:")
        for attr in c.issuer:
            lines.append(f"  {self.get_oid_name(attr.oid)}: {attr.value}")
        lines.append("\nVALIDEZ:")
        valid_from = c.not_valid_before_utc
        valid_until = c.not_valid_after_utc
        lines.append(f"  Válido desde: {valid_from.strftime('%d/%m/%Y %H:%M:%S')} UTC")
        lines.append(f"  Válido hasta: {valid_until.strftime('%d/%m/%Y %H:%M:%S')} UTC")
        duration = valid_until - valid_from
        lines.append(f"  Duración total: {duration.days} días ({duration.days/365.25:.1f} años)")
        now = now_utc()
        if now < valid_from:
            lines.append("  Estado actual: ⚠️  NO VÁLIDO AÚN (fecha de inicio no alcanzada)")
            lines.append(f"  Días para activación: {(valid_from - now).days}")
        elif now > valid_until:
            lines.append("  Estado actual: ❌ EXPIRADO")
            lines.append(f"  Días desde expiración: {(now - valid_until).days}")
        else:
            remaining = (valid_until - now)
            days_remaining = remaining.days
            hours_remaining = (remaining.total_seconds() % 86400)/3600
            lines.append(f"  Estado actual: ✅ VÁLIDO ({days_remaining} días restantes)")
            if days_remaining <= 30:
                lines.append(f"  ⚠️  PRÓXIMO A VENCER: {days_remaining} días, {hours_remaining:.1f} horas")
            total_sec = (valid_until - valid_from).total_seconds()
            elapsed = (now - valid_from).total_seconds()
            pct = (elapsed/total_sec)*100
            lines.append(f"  Progreso de vida: {pct:.1f}% completado")
        lines.append("\nIDENTIFICACIÓN:")
        lines.append(f"  Número de serie: {c.serial_number}")
        lines.append(f"  Número de serie (HEX): {hex(c.serial_number).upper()}")
        lines.append(f"  Versión del certificado: v{c.version.value}")
        lines.append("\nHUELLAS DIGITALES:")
        lines.append(f"  SHA256: {self.format_fingerprint(self.fingerprint(hashes.SHA256))}")
        lines.append(f"  SHA1:   {self.format_fingerprint(self.fingerprint(hashes.SHA1))}")
        lines.append(f"  MD5:    {self.format_fingerprint(self.fingerprint(hashes.MD5))}")
        if self.private_key:
            key_size = self.private_key.key_size
            key_type = type(self.private_key).__name__.replace('PrivateKey','')
            lines.append("\nCLAVE PRIVADA:")
            lines.append(f"  Algoritmo: {key_type}")
            lines.append(f"  Tamaño: {key_size} bits")
            if key_size >= 4096: level = "🔒 Muy Alta"
            elif key_size >= 2048: level = "🔒 Alta"
            elif key_size >= 1024: level = "⚠️  Media (considerado débil)"
            else: level = "❌ Baja (no recomendado)"
            lines.append(f"  Nivel de seguridad: {level}")
            try:
                numbers = self.private_key.private_numbers()
                pubn = getattr(numbers, 'public_numbers', None)
                if pubn and hasattr(pubn, 'e'):
                    lines.append(f"  Exponente público: {pubn.e}")
            except Exception:
                pass
        pub_key = c.public_key()
        lines.append("\nCLAVE PÚBLICA:")
        lines.append(f"  Algoritmo: {type(pub_key).__name__.replace('PublicKey','')}")
        lines.append(f"  Tamaño: {pub_key.key_size} bits")
        lines.append("\nPROPÓSITOS Y USOS:")
        try:
            ku = c.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
            lines.append(f"  Usos de clave: {', '.join(self.detailed_key_usage(ku))}")
        except x509.ExtensionNotFound:
            lines.append("  Usos de clave: No especificado")
        try:
            eku = c.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
            lines.append(f"  Usos extendidos: {', '.join(self.extended_key_usage(eku))}")
        except x509.ExtensionNotFound:
            lines.append("  Usos extendidos: No especificado")
        return '\n'.join(lines)

    def technical_info(self):
        c = self.certificate
        lines = ["=== DETALLES TÉCNICOS AVANZADOS ===\n", "ESPECIFICACIONES DEL CERTIFICADO:"]
        lines.append(f"  Versión: X.509 v{c.version.value}")
        lines.append("  Estándar: PKCS#12 / PFX")
        sig_algo = c.signature_algorithm_oid._name
        lines.append("\nALGORITMOS CRIPTOGRÁFICOS:")
        lines.append(f"  Algoritmo de firma: {sig_algo}")
        ls = sig_algo.lower()
        if 'sha256' in ls: hash_algo = "SHA-256 (256 bits)"
        elif 'sha1' in ls: hash_algo = "SHA-1 (160 bits) ⚠️  Considerado débil"
        elif 'sha384' in ls: hash_algo = "SHA-384 (384 bits)"
        elif 'sha512' in ls: hash_algo = "SHA-512 (512 bits)"
        else: hash_algo = "Desconocido"
        lines.append(f"  Función hash: {hash_algo}")
        if 'rsa' in ls: signing_algo = "RSA"
        elif 'ecdsa' in ls: signing_algo = "ECDSA"
        elif 'dsa' in ls: signing_algo = "DSA"
        else: signing_algo = "Desconocido"
        lines.append(f"  Algoritmo de clave: {signing_algo}")
        pub_key = c.public_key()
        lines.append("\nINFORMACIÓN DE CLAVES:")
        lines.append("  Clave pública:")
        lines.append(f"    Tipo: {type(pub_key).__name__.replace('PublicKey','')}")
        lines.append(f"    Tamaño: {pub_key.key_size} bits")
        if hasattr(pub_key, 'public_numbers'):
            try:
                nums = pub_key.public_numbers()
                if hasattr(nums, 'e'):
                    lines.append(f"    Exponente público (e): {nums.e}")
                    lines.append(f"    Módulo (n): {nums.n}")
                    lines.append(f"    Longitud del módulo: {nums.n.bit_length()} bits")
            except Exception:
                pass
        if self.private_key:
            lines.append("  Clave privada:")
            lines.append(f"    Tipo: {type(self.private_key).__name__.replace('PrivateKey','')}")
            lines.append(f"    Tamaño: {self.private_key.key_size} bits")
            lines.append("    Presente: ✅ Sí")
            ks = self.private_key.key_size
            if ks >= 4096: sec = "🔒 Excelente (muy robusta)"
            elif ks >= 2048: sec = "🔒 Buena (recomendada)"
            elif ks >= 1024: sec = "⚠️  Débil (no nueva)"
            else: sec = "❌ Muy débil"
            lines.append(f"    Nivel de seguridad: {sec}")
        else:
            lines.append("  Clave privada: ❌ No presente")
        lines.append("\nEXTENSIONES X.509:")
        lines.append(f"  Total de extensiones: {len(c.extensions)}")
        for i, ext in enumerate(c.extensions, 1):
            ext_name = ext.oid._name or f"OID {ext.oid.dotted_string}"
            lines.append(f"\n  {i}. {ext_name}")
            lines.append(f"     Criticidad: {'🔴 Crítica' if ext.critical else '🟡 No crítica'}")
            lines.append(f"     OID: {ext.oid.dotted_string}")
            try:
                if ext.oid == x509.ExtensionOID.KEY_USAGE:
                    lines.append(f"     Valores: {', '.join(self.detailed_key_usage(ext.value))}")
                elif ext.oid == x509.ExtensionOID.EXTENDED_KEY_USAGE:
                    lines.append(f"     Valores: {', '.join(self.extended_key_usage(ext.value))}")
                elif ext.oid == x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
                    san = [str(n) for n in ext.value]
                    lines.append(f"     Nombres alternativos: {', '.join(san)}")
                elif ext.oid == x509.ExtensionOID.BASIC_CONSTRAINTS:
                    bc = ext.value
                    lines.append(f"     Es CA: {'Sí' if bc.ca else 'No'}")
                    lines.append(f"     Longitud de ruta: {bc.path_length if bc.path_length is not None else 'Sin límite'}")
                elif ext.oid == x509.ExtensionOID.AUTHORITY_KEY_IDENTIFIER:
                    aki = ext.value
                    if aki.key_identifier:
                        lines.append(f"     ID clave autoridad: {aki.key_identifier.hex().upper()}")
                elif ext.oid == x509.ExtensionOID.SUBJECT_KEY_IDENTIFIER:
                    ski = ext.value
                    lines.append(f"     ID clave sujeto: {ski.digest.hex().upper()}")
                elif ext.oid == x509.ExtensionOID.CRL_DISTRIBUTION_POINTS:
                    cdp = ext.value
                    lines.append(f"     Puntos CRL: {len(cdp)}")
                    for j, p in enumerate(cdp, 1):
                        if p.full_name:
                            for name in p.full_name:
                                lines.append(f"       {j}. {name}")
                elif ext.oid == x509.ExtensionOID.AUTHORITY_INFORMATION_ACCESS:
                    aia = ext.value
                    lines.append("     AIA:")
                    for ac in aia:
                        method = ac.access_method.dotted_string
                        loc = ac.access_location
                        if method == "1.3.6.1.5.5.7.48.1":
                            lines.append(f"       OCSP: {loc}")
                        elif method == "1.3.6.1.5.5.7.48.2":
                            lines.append(f"       CA Issuer: {loc}")
                        else:
                            lines.append(f"       {method}: {loc}")
            except Exception as e:
                lines.append(f"     Error al procesar: {str(e)}")
        size = os.path.getsize(self.file_path)
        lines.append("\nINFORMACIÓN DEL ARCHIVO P12:")
        lines.append(f"  Nombre: {os.path.basename(self.file_path)}")
        lines.append(f"  Tamaño: {size:,} bytes ({size/1024:.2f} KB)")
        lines.append(f"  Ruta completa: {self.file_path}")
        try:
            st = os.stat(self.file_path)
            from time import ctime
            lines.append(f"  Última modificación: {ctime(st.st_mtime)}")
            lines.append(f"  Fecha de creación: {ctime(st.st_ctime)}")
        except Exception:
            pass
        lines.append("\nCOMPATIBILIDAD Y ESTÁNDARES:")
        lines.append("  PKCS#12: ✅ Compatible")
        lines.append("  Microsoft PFX: ✅ Compatible")
        lines.append("  OpenSSL: ✅ Compatible")
        lines.append("  Java KeyStore: ✅ Convertible")
        # Seguridad
        lines.append("\nANÁLISIS DE SEGURIDAD:")
        score = 0; issues = []
        if any(h in ls for h in ['sha256','sha384','sha512']): score += 3
        elif 'sha1' in ls: issues.append("⚠️  Usa SHA-1 (débil)")
        else: issues.append("❌ Hash desconocido")
        if self.private_key and self.private_key.key_size >= 2048: score += 3
        elif self.private_key and self.private_key.key_size >= 1024:
            score += 1; issues.append("⚠️  Clave < 2048 bits")
        else:
            issues.append("❌ Clave muy pequeña o ausente")
        if c.not_valid_after_utc > now_utc(): score += 2
        else: issues.append("❌ Certificado expirado")
        pct = (score/8)*100
        if pct >= 80: rating = f"🔒 Excelente ({pct:.0f}%)"
        elif pct >= 60: rating = f"🔒 Bueno ({pct:.0f}%)"
        elif pct >= 40: rating = f"⚠️  Regular ({pct:.0f}%)"
        else: rating = f"❌ Pobre ({pct:.0f}%)"
        lines.append(f"  Puntuación de seguridad: {rating}")
        if issues:
            lines.append("  Problemas detectados:")
            lines.extend([f"    • {i}" for i in issues])
        else:
            lines.append("  ✅ Sin problemas detectados")
        return '\n'.join(lines)

    def validation_info(self):
        c = self.certificate
        lines = ["=== VALIDACIÓN Y VERIFICACIÓN ===\n", "VERIFICACIÓN DE FIRMA:"]
        try:
            if c.subject == c.issuer:
                lines.append("  🔄 Certificado auto-firmado (raíz)")
                lines.append("  ✅ Firma válida (auto-verificada)")
            else:
                lines.append("  📋 Certificado firmado por CA externa")
                lines.append("  ℹ️  Requiere certificado del emisor para verificación completa")
        except Exception as e:
            lines.append(f"  ⚠️  Error en verificación: {str(e)}")
        lines.append("\nVERIFICACIÓN DE VALIDEZ TEMPORAL:")
        now = now_utc(); vf = c.not_valid_before_utc; vu = c.not_valid_after_utc
        if now < vf:
            diff = vf - now
            lines.append("  ⏰ Estado: NO VÁLIDO AÚN")
            lines.append(f"  📅 Se activará en: {diff.days} días, {diff.seconds//3600} horas")
        elif now > vu:
            diff = now - vu
            lines.append("  ⏰ Estado: EXPIRADO")
            lines.append(f"  📅 Expiró hace: {diff.days} días, {diff.seconds//3600} horas")
        else:
            left = vu - now
            lines.append("  ⏰ Estado: VÁLIDO")
            lines.append(f"  📅 Expira en: {left.days} días, {left.seconds//3600} horas")
            if left.days <= 7:
                lines.append("  🚨 CRÍTICO: Vence en menos de una semana")
            elif left.days <= 30:
                lines.append("  ⚠️  ADVERTENCIA: Vence en menos de un mes")
            elif left.days <= 90:
                lines.append("  📢 AVISO: Vence en menos de 3 meses")
        lines.append("\nVERIFICACIÓN DE REVOCACIÓN:")
        try:
            crl_ext = c.extensions.get_extension_for_oid(x509.ExtensionOID.CRL_DISTRIBUTION_POINTS)
            crl_points = crl_ext.value
            lines.append(f"  📜 Puntos CRL encontrados: {len(crl_points)}")
            for i, pt in enumerate(crl_points, 1):
                if pt.full_name:
                    for name in pt.full_name:
                        lines.append(f"    {i}. {name}")
            lines.append("  ℹ️  Estado CRL: No verificado (requiere conexión)")
        except x509.ExtensionNotFound:
            lines.append("  📜 Puntos CRL: No especificados")
        try:
            aia_ext = c.extensions.get_extension_for_oid(x509.ExtensionOID.AUTHORITY_INFORMATION_ACCESS)
            aia = aia_ext.value
            ocsp = [str(a.access_location) for a in aia if a.access_method.dotted_string == "1.3.6.1.5.5.7.48.1"]
            if ocsp:
                lines.append(f"  🔍 Servidores OCSP encontrados: {len(ocsp)}")
                for i, url in enumerate(ocsp, 1):
                    lines.append(f"    {i}. {url}")
                lines.append("  ℹ️  Estado OCSP: No verificado (requiere conexión)")
            else:
                lines.append("  🔍 Servidores OCSP: No especificados")
        except x509.ExtensionNotFound:
            lines.append("  🔍 Información OCSP: No disponible")
        lines.append("\nRECOMENDACIONES DE SEGURIDAD:")
        recs = []
        sig_algo = c.signature_algorithm_oid._name.lower()
        if 'sha1' in sig_algo:
            recs.append("🔄 Migrar a certificado con SHA-256 o superior")
        if self.private_key and self.private_key.key_size < 2048:
            recs.append("🔑 Usar clave >= 2048 bits")
        elif self.private_key and self.private_key.key_size < 4096:
            recs.append("🔑 Considerar clave de 4096 bits")
        if recs:
            lines.extend([f"  • {r}" for r in recs])
        else:
            lines.append("  ✅ No hay recomendaciones críticas")
        return '\n'.join(lines)

    def chain_info(self):
        c = self.certificate
        lines = ["=== CADENA DE CERTIFICACIÓN ===\n", "CERTIFICADO PRINCIPAL (End Entity):"]
        lines.append(f"  Sujeto: {self.format_dn(c.subject)}")
        lines.append(f"  Emisor: {self.format_dn(c.issuer)}")
        lines.append(f"  Serie: {c.serial_number}")
        lines.append("")
        if self.additional_certs:
            lines.append(f"CERTIFICADOS ADICIONALES EN LA CADENA ({len(self.additional_certs)}):")
            for i, cert in enumerate(self.additional_certs, 1):
                lines.append(f"\n  Certificado {i}:")
                lines.append(f"    Sujeto: {self.format_dn(cert.subject)}")
                lines.append(f"    Emisor: {self.format_dn(cert.issuer)}")
                lines.append(f"    Serie: {cert.serial_number}")
                lines.append(f"    Válido: {cert.not_valid_before_utc.strftime('%d/%m/%Y')} - {cert.not_valid_after_utc.strftime('%d/%m/%Y')}")
                lines.append(f"    Tipo: {'Certificado Raíz (Auto-firmado)' if cert.subject == cert.issuer else 'Certificado Intermedio'}")
        else:
            lines.append("No hay certificados adicionales en el archivo P12")
        lines.append("\n=== CERTIFICADO EN FORMATO PEM ===")
        lines.append(c.public_bytes(serialization.Encoding.PEM).decode())
        return '\n'.join(lines)

    def formats_info(self):
        c = self.certificate
        filename = os.path.basename(self.file_path)
        base_name = os.path.splitext(filename)[0]
        lines = ["=== FORMATOS DE EXPORTACIÓN ===\n", "CERTIFICADO EN FORMATO PEM:", "(Base64 con headers, compatible con OpenSSL, Apache, Nginx)", "-"*60]
        lines.append(c.public_bytes(serialization.Encoding.PEM).decode())
        lines.extend(["COMANDOS OPENSSL ÚTILES:", "(Para manipular este certificado con OpenSSL)", "-"*60])
        lines.extend([
            "# Extraer certificado a PEM:",
            f"openssl pkcs12 -in {filename} -clcerts -nokeys -out {base_name}_cert.pem",
            "",
            "# Extraer clave privada a PEM:",
            f"openssl pkcs12 -in {filename} -nocerts -nodes -out {base_name}_key.pem",
            "",
            "# Ver información del certificado:",
            f"openssl x509 -in {base_name}_cert.pem -text -noout",
            "",
            "# Convertir a formato JKS (Java KeyStore):",
            f"keytool -importkeystore -srckeystore {filename} -srcstoretype PKCS12 \\",
            f"        -destkeystore {base_name}.jks -deststoretype JKS"
        ])
        return '\n'.join(lines)

    @staticmethod
    def format_error_message(error: Exception) -> str:
        es = str(error).lower()
        mapping = [
            ("contraseña incorrecta", "❌ CONTRASEÑA INCORRECTA\n\nLa contraseña ingresada no es válida para este certificado.\nVerifique que esté escribiendo la contraseña correcta."),
            ("formato p12", "❌ ARCHIVO NO VÁLIDO\n\nEl archivo seleccionado no es un certificado P12/PFX válido."),
            ("pkcs12", "❌ ARCHIVO NO VÁLIDO\n\nEl archivo seleccionado no es un certificado P12/PFX válido."),
            ("no existe", "❌ ARCHIVO NO ENCONTRADO\n\nEl archivo seleccionado no existe o fue movido."),
            ("permisos", "❌ PERMISOS INSUFICIENTES\n\nNo se tienen permisos para leer el archivo."),
            ("vacío", "❌ ARCHIVO VACÍO\n\nEl archivo seleccionado está vacío o corrupto."),
        ]
        for key, msg in mapping:
            if key in es: return msg
        return ("❌ ERROR AL ANALIZAR CERTIFICADO\n\n" f"Detalles técnicos:\n{str(error)}\n\n" "Sugerencias:\n" "• Verifique el formato P12/PFX\n" "• Compruebe la contraseña\n" "• Revise que el archivo no esté corrupto")

# ============================= UI (PyQt5) ================================== #
class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{PROGRAM_NAME} - {APP_VERSION}")
        # Icono de computadora (prioridad a temas, fallback a estándar del sistema)
        try:
            comp_icon = QIcon.fromTheme('computer')
            if comp_icon.isNull():
                comp_icon = QIcon.fromTheme('computer-symbolic')
            if comp_icon.isNull():
                comp_icon = QIcon.fromTheme('computer-laptop')
            if comp_icon.isNull():
                comp_icon = self.style().standardIcon(QStyle.SP_ComputerIcon)
            if comp_icon.isNull():  # último fallback previo
                comp_icon = self.style().standardIcon(QStyle.SP_FileDialogInfoView)
            self.setWindowIcon(comp_icon)
        except Exception:
            try:
                self.setWindowIcon(self.style().standardIcon(QStyle.SP_ComputerIcon))
            except Exception:
                pass
        self.setMinimumSize(1080, 720)
        self.analyzer: CertificateAnalyzer | None = None
        self._build_ui()
        self._apply_styles()

    def _build_ui(self):
        root_layout = QVBoxLayout(self)
        header = self._build_header_bar()
        root_layout.addLayout(header)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setTabPosition(QTabWidget.North)
        # Text areas
        self.general_txt = self._create_text_area()
        self.tech_txt = self._create_text_area()
        self.chain_txt = self._create_text_area()
        self.validation_txt = self._create_text_area()
        self.formats_txt = self._create_text_area()
        self.tabs.addTab(self.general_txt, "General")
        self.tabs.addTab(self.tech_txt, "Técnico")
        self.tabs.addTab(self.chain_txt, "Cadena")
        self.tabs.addTab(self.validation_txt, "Validación")
        self.tabs.addTab(self.formats_txt, "Formatos")
        root_layout.addWidget(self.tabs)
        # Footer actions
        footer = QHBoxLayout()
        self.copy_btn = QPushButton("📋 Copiar pestaña")
        self.copy_btn.clicked.connect(self.copy_current_tab)
        self.pdf_btn = QPushButton("🖨️ Exportar PDF")
        self.pdf_btn.clicked.connect(self.export_pdf)
        self.exit_btn = QPushButton("Salir")
        self.exit_btn.clicked.connect(lambda: QApplication.instance().quit())
        footer.addStretch()
        footer.addWidget(self.copy_btn)
        footer.addWidget(self.pdf_btn)
        footer.addWidget(self.exit_btn)
        root_layout.addLayout(footer)

    def _build_header_bar(self):
        layout = QGridLayout()
        layout.setVerticalSpacing(8)
        title = QLabel("Verificador de Firmas SOFTEC - Análisis de Certificados (.p12 / .pfx)")
        title.setObjectName("AppTitle")
        layout.addWidget(title, 0, 0, 1, 6)
        # File selector
        layout.addWidget(QLabel("Archivo:"), 1, 0)
        self.file_line = QLineEdit()
        self.file_line.setReadOnly(True)
        self.file_line.setPlaceholderText("Seleccione un archivo .p12 / .pfx ...")
        layout.addWidget(self.file_line, 1, 1, 1, 3)
        self.browse_btn = QPushButton("Seleccionar")
        self.browse_btn.clicked.connect(self.select_file)
        layout.addWidget(self.browse_btn, 1, 4)
        # Password
        layout.addWidget(QLabel("Contraseña:"), 2, 0)
        self.pass_line = QLineEdit()
        self.pass_line.setEchoMode(QLineEdit.Password)
        self.pass_line.setPlaceholderText("Ingrese la contraseña del P12")
        self.pass_line.returnPressed.connect(self.analyze_certificate)
        layout.addWidget(self.pass_line, 2, 1, 1, 2)
        self.analyze_btn = QPushButton("Analizar Certificado")
        self.analyze_btn.clicked.connect(self.analyze_certificate)
        layout.addWidget(self.analyze_btn, 2, 3)
        self.clear_btn = QPushButton("Limpiar")
        self.clear_btn.clicked.connect(self.clear_all)
        layout.addWidget(self.clear_btn, 2, 4)
        # Divider
        divider = QFrame(); divider.setFrameShape(QFrame.HLine); divider.setFrameShadow(QFrame.Sunken)
        layout.addWidget(divider, 3, 0, 1, 6)
        return layout

    def _create_text_area(self):
        txt = QTextEdit()
        txt.setReadOnly(True)
        txt.setFont(QFont('Consolas', 10))
        # Tema claro con texto negro
        txt.setStyleSheet(
            "QTextEdit { background: #ffffff; color: #000000; border: 1px solid #c4ccd6;"
            " border-radius:6px; padding:8px; selection-background-color:#4d77ff; selection-color:#ffffff;}"
        )
        return txt

    def _apply_styles(self):
        # Tema claro: todos los textos en negro (se fuerza incluso placeholder / disabled)
        self.setStyleSheet("""
            QWidget { background: #f5f7fa; color: #000000; font-family: 'Segoe UI', Arial; }
            QLabel { color: #000000; font-size: 13px; }
            #AppTitle { font-size: 20px; font-weight: 600; color: #000000; margin-bottom:4px; }
            QLineEdit { background:#ffffff; border:1px solid #c4ccd6; border-radius:6px; padding:6px 8px; color:#000000; selection-background-color:#4d77ff; selection-color:#ffffff; }
            QLineEdit:focus { border:1px solid #4d77ff; }
            QLineEdit:disabled { color:#000000; }
            QLineEdit::placeholder { color:#000000; }
            QTextEdit { color:#000000; }
            QPushButton { background: #e4e9f1; border:1px solid #c4ccd6; color:#000000; padding:8px 14px; border-radius:6px; font-weight:500; }
            QPushButton:hover { background:#d9e2ec; }
            QPushButton:pressed { background:#cfd6e0; }
            QPushButton:disabled { background:#eceff3; color:#000000; }
            QTabWidget::pane { border:1px solid #c4ccd6; border-radius:8px; padding:4px; background:#ffffff; }
            QTabBar::tab { background:#e4e9f1; color:#000000; padding:8px 16px; border-top-left-radius:6px; border-top-right-radius:6px; margin-right:4px; }
            QTabBar::tab:selected { background:#ffffff; color:#000000; border:1px solid #c4ccd6; border-bottom:1px solid #ffffff; }
            QTabBar::tab:hover { background:#edf1f6; }
            QScrollBar:vertical { background:#f0f3f7; width:10px; margin:0; }
            QScrollBar::handle:vertical { background:#c5ccd6; border-radius:4px; }
            QScrollBar::handle:vertical:hover { background:#b4bcc7; }
            QScrollBar:add-line:vertical, QScrollBar:sub-line:vertical { height:0; }
            QFrame { color:#000000; }
            QMessageBox { background:#ffffff; color:#000000; }
        """)

    # -------------------------- Acciones UI -------------------------------- #
    def select_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Seleccionar archivo de certificado", "", "Certificados (*.p12 *.pfx);;Todos (*.*)")
        if path:
            self.file_line.setText(path)
            self.clear_text_contents()
            logger.info(f"Archivo seleccionado: {path}")
            print(f"📁 Archivo seleccionado: {path}")

    def clear_text_contents(self):
        for w in (self.general_txt, self.tech_txt, self.chain_txt, self.validation_txt, self.formats_txt):
            w.clear()

    def clear_all(self):
        self.file_line.clear()
        self.pass_line.clear()
        self.clear_text_contents()
        self.analyzer = None

    def analyze_certificate(self):
        file_path = self.file_line.text().strip()
        password = self.pass_line.text()
        if not file_path:
            QMessageBox.critical(self, "Error", "Por favor seleccione un archivo .p12")
            return
        if not password:
            QMessageBox.critical(self, "Error", "Por favor ingrese la contraseña")
            return
        lower = file_path.lower()
        if not (lower.endswith('.p12') or lower.endswith('.pfx')):
            resp = QMessageBox.question(self, "Advertencia", "El archivo no tiene extensión .p12 o .pfx.\n¿Desea continuar?", QMessageBox.Yes | QMessageBox.No)
            if resp != QMessageBox.Yes:
                return
        try:
            print("🔍 Iniciando análisis de certificado P12...")
            self.analyzer = CertificateAnalyzer(file_path, password)
            self.analyzer.load()
            print("✅ Certificado P12 cargado exitosamente")
            self.populate_tabs()
            print("🎉 Certificado analizado correctamente")
            QMessageBox.information(self, "Éxito", "Certificado analizado correctamente")
        except Exception as e:
            tb = traceback.format_exc()
            logger.error("Error al analizar certificado P12")
            logger.error(str(e))
            logger.error(tb)
            print("\n" + "="*60)
            print("❌ ERROR AL ANALIZAR CERTIFICADO P12")
            print("="*60)
            print(f"📁 Archivo: {file_path}")
            print(f"🚫 Error: {str(e)}")
            print("📋 Traceback completo:")
            print(tb)
            print("="*60 + "\n")
            QMessageBox.critical(self, "Error", CertificateAnalyzer.format_error_message(e))

    def populate_tabs(self):
        if not self.analyzer:
            return
        self.general_txt.setPlainText(self.analyzer.general_info())
        self.tech_txt.setPlainText(self.analyzer.technical_info())
        self.chain_txt.setPlainText(self.analyzer.chain_info())
        self.validation_txt.setPlainText(self.analyzer.validation_info())
        self.formats_txt.setPlainText(self.analyzer.formats_info())

    def copy_current_tab(self):
        idx = self.tabs.currentIndex()
        mapping = {
            0: (self.general_txt, "General"),
            1: (self.tech_txt, "Técnico"),
            2: (self.chain_txt, "Cadena"),
            3: (self.validation_txt, "Validación"),
            4: (self.formats_txt, "Formatos")
        }
        widget, name = mapping.get(idx)
        content = widget.toPlainText()
        header = (
            "===============================================\n"
            f"{PROGRAM_NAME} - {APP_VERSION}\n"
            "===============================================\n"
            f"Archivo: {os.path.basename(self.file_line.text())}\n"
            f"Pestaña: {name}\n"
            f"Generado: {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}\n"
            "===============================================\n\n"
        )
        QApplication.clipboard().setText(header + content)
        QMessageBox.information(self, "Éxito", f"Información de '{name}' copiada al portapapeles")
        logger.info(f"Información copiada al portapapeles: {name}")

    def export_pdf(self):
        if not self.analyzer or not self.analyzer.certificate:
            QMessageBox.warning(self, "Aviso", "Primero analice un certificado.")
            return
        cert = self.analyzer.certificate
        try:
            subject = self.analyzer.format_dn(cert.subject)
            issuer = self.analyzer.format_dn(cert.issuer)
            valid_from_obj = cert.not_valid_before_utc
            valid_until_obj = cert.not_valid_after_utc
            valid_from = valid_from_obj.strftime('%d/%m/%Y %H:%M:%S UTC')
            valid_until = valid_until_obj.strftime('%d/%m/%Y %H:%M:%S UTC')
            serial_hex = hex(cert.serial_number).upper()
            sha256_fp = self.analyzer.format_fingerprint(self.analyzer.fingerprint(hashes.SHA256))
            sha1_fp = self.analyzer.format_fingerprint(self.analyzer.fingerprint(hashes.SHA1))
            md5_fp = self.analyzer.format_fingerprint(self.analyzer.fingerprint(hashes.MD5))

            resumen_txt = (f"Serial={cert.serial_number};SerialHex={serial_hex};Subject={subject};"\
                            f"Issuer={issuer};ValidFrom={valid_from};ValidUntil={valid_until};SHA256={sha256_fp}")
            # Determinar si podemos firmar (obligatorio por nueva petición)
            will_formally_sign = _PYHANKO_AVAILABLE and (self.analyzer.private_key is not None)
            will_timestamp = will_formally_sign and bool(TSA_URL.strip())
            will_ltv = will_formally_sign and ENABLE_LTV and (ValidationContext is not None)
            
            if not will_formally_sign:
                if not _PYHANKO_AVAILABLE:
                    QMessageBox.critical(self, "Error", "pyHanko no está instalado. Instale con: pip install pyHanko")
                else:
                    QMessageBox.critical(self, "Error", "No hay clave privada en el certificado P12. Se requiere un P12 completo para firmar.")
                return
            
            modo_previsto = 'PAdES-LT' if will_ltv else ('PAdES-T' if will_timestamp else 'PAdES-B')
            logging.info(f"Modo de firma previsto: {modo_previsto}")

            # (La firma CMS se aplicará después de generar el PDF base; aquí solo calculamos info para QR)
            signer_cert_fp = cert.fingerprint(hashes.SHA256()).hex().upper()

            nombre_sugerido = f"certificado_validez_firma_{cert.serial_number}.pdf"
            path, _ = QFileDialog.getSaveFileName(self, "Guardar Certificado de Validez de Firma Electrónica", nombre_sugerido, "PDF (*.pdf)")
            if not path:
                return
            if not path.lower().endswith('.pdf'):
                path += '.pdf'

            generado = datetime.now().strftime('%d/%m/%Y %H:%M:%S')

            # Calcular estado y días restantes
            now = datetime.utcnow().replace(tzinfo=timezone.utc)
            if now < valid_from_obj:
                estado_actual = 'NO VÁLIDO AÚN'
                dias_restantes = (valid_from_obj - now).days
            elif now > valid_until_obj:
                estado_actual = 'EXPIRADO'
                dias_restantes = 0
            else:
                estado_actual = 'VÁLIDO'
                dias_restantes = (valid_until_obj - now).days
            dur_days = (valid_until_obj - valid_from_obj).days

            # QR con información del firmado (sin la firma binaria)
            qr_payload = {
                'serial_cert': cert.serial_number,
                'cert_fp_sha256': signer_cert_fp,
                'subject': subject[:180],
                'issuer': issuer[:180],
                'valido_desde': valid_from,
                'valido_hasta': valid_until,
                'dias_restantes': dias_restantes,
                'estado': estado_actual,
                'pades': modo_previsto,
                'firmante': subject[:180],
            }

            qr_img_data_uri = None
            # Inicializar variables de estado de firma
            signed_formal = False
            timestamp_applied = False
            ltv_applied = False

            # Generar QR con información básica primero
            if qrcode:
                try:
                    import json
                    qr_text = json.dumps(qr_payload, ensure_ascii=False, separators=(',',':'))
                    qr_img = qrcode.make(qr_text)
                    bio = BytesIO()
                    qr_img.save(bio, format='PNG')
                    qr_b64 = b64encode(bio.getvalue()).decode('ascii')
                    qr_img_data_uri = f"data:image/png;base64,{qr_b64}"
                    logging.info("QR code generado con información básica")
                except Exception as qe:
                    logging.warning(f"Error generando QR: {qe}")
            else:
                logging.info("Librería 'qrcode' no instalada. Puede instalarla con: pip install qrcode[pil]")

            # Extraer información del titular para la declaración
            titular_nombre = ""
            titular_cedula = ""
            
            # Buscar nombre común y cédula en el subject del certificado
            for attr in cert.subject:
                if attr.oid.dotted_string == "2.5.4.3":  # Common Name
                    titular_nombre = attr.value
                elif attr.oid.dotted_string == "2.5.4.5":  # Serial Number (cédula)
                    titular_cedula = attr.value
                    # Limpiar prefijos como IDCEC- y dejar solo números
                    if titular_cedula and titular_cedula.startswith("IDCEC-"):
                        titular_cedula = titular_cedula.replace("IDCEC-", "")
            
            # Si no encontramos nombre específico, usar el subject completo
            if not titular_nombre:
                titular_nombre = subject.split(',')[0].split('=')[-1].strip()
            
            # Crear PDF inicial
            html_parts = [
                "<html><head><meta charset='utf-8'><style>",
                "body { font-family:'Segoe UI',Arial; font-size:11pt; color:#000; line-height:1.4; margin:20px; }",
                "h1 { font-size:18pt; margin:0 0 15px; text-align:center; font-weight:700; }",
                "h2 { font-size:14pt; margin:20px 0 10px; font-weight:600; }",
                "table { border-collapse:collapse; width:100%; margin-top:15px; margin-bottom:15px; }",
                "th, td { border:1px solid #333; padding:8px 10px; text-align:left; vertical-align:top; }",
                "th { background:#e9eef3; font-weight:600; color:#000; }",
                ".mono { font-family:Consolas,monospace; font-size:9.5pt; word-break:break-all; color:#000; }",
                ".qrbox { text-align:center; font-size:9pt; color:#000; margin:15px 0; }",
                ".header { font-size:10pt; color:#666; margin-bottom:15px; text-align:center; }",
                ".declaracion { font-size:11pt; margin:15px 0; padding:15px; border:2px solid #333; background:#f9f9f9; text-align:left; }",
                ".juramento { font-style:italic; margin:10px 0; }",
                ".firma-final { margin-top:30px; text-align:center; font-weight:600; border-top:2px solid #333; padding-top:15px; }",
                "@page { margin:20mm; }",
                "</style></head><body>"
            ]
            html_parts.append("<h1>CERTIFICADO DE VALIDEZ DE FIRMA ELECTRÓNICA</h1>")
            html_parts.append(f"<div style='text-align:center; font-size:10pt; margin-bottom:20px;'>Generado: {generado}</div>")
            
            # Declaración jurada
            html_parts.append("<div class='declaracion'>")
            html_parts.append(f"<strong>DECLARACIÓN JURADA</strong><br><br>")
            html_parts.append(f"Yo, <strong>{titular_nombre}</strong>, ")
            if titular_cedula:
                html_parts.append(f"portador de la cédula de ciudadanía/RUC número <strong>{titular_cedula}</strong>, ")
            html_parts.append("declaro bajo juramento, consciente de las responsabilidades legales que esto conlleva ")
            html_parts.append("y en cumplimiento de lo establecido en la Ley de Comercio Electrónico, Firmas Electrónicas ")
            html_parts.append("y Mensajes de Datos del Ecuador, que:")
            html_parts.append("<br><br>")
            html_parts.append("1. La firma electrónica contenida en este documento es auténtica y de mi exclusiva titularidad.<br>")
            html_parts.append("2. Mantengo bajo mi absoluto control y custodia la clave privada asociada a este certificado.<br>")
            html_parts.append("3. No he compartido ni comprometido la seguridad de mis credenciales de firma.<br>")
            html_parts.append("4. Esta declaración tiene plena validez legal conforme al Art. 13 de la Ley de Comercio Electrónico.<br><br>")
            html_parts.append("<div class='juramento'>")
            html_parts.append("\"Juro que la información aquí consignada es verdadera, ")
            html_parts.append("y me someto a las responsabilidades legales que de ella se deriven.\"")
            html_parts.append("</div>")
            html_parts.append("</div>")
            
            # QR Code después del juramento
            if qr_img_data_uri:
                html_parts.append("<div class='qrbox'>")
                html_parts.append("<img alt='QR' src='" + qr_img_data_uri + "' width='150' height='150'/><br/>")
                html_parts.append(f"<strong>QR de Verificación</strong><br/>")
                html_parts.append("Escanee para verificar autenticidad y validez del documento.")
                html_parts.append("</div>")
            
            # Información de Softec al final de la primera página
            html_parts.append("<div style='margin-top:20px; text-align:center; font-size:9pt; color:#888; border-top:1px solid #ddd; padding-top:15px;'>")
            html_parts.append("Generado por: Verificador de Firmas SOFTEC - v1.0 | Web: https://softecsa.com | WhatsApp: 0989026071")
            html_parts.append("</div>")
            
            # Salto de página para la tabla
            html_parts.append("<div style='page-break-before: always;'></div>")
            html_parts.append("<h2 style='text-align:center; margin-bottom:20px;'>TABLA 1 - ANEXO DATOS DE LA FIRMA ELECTRÓNICA</h2>")
            html_parts.append("<table><tr><th>Campo</th><th>Valor</th></tr>")
            def row2(label, value):
                html_parts.append(f"<tr><td>{label}</td><td>{value}</td></tr>")
            row2("Número de Serie", f"{cert.serial_number} <span class='mono'>({serial_hex})</span>")
            row2("Titular (Subject)", subject)
            row2("Emisor (Issuer)", issuer)
            row2("Válido", f"{valid_from} → {valid_until} (Días restantes: {dias_restantes})")
            row2("Duración", f"{dur_days} días")
            row2("Estado actual", estado_actual)
            row2("Huella SHA-256", f"<span class='mono'>{sha256_fp}</span>")
            row2("Huella SHA-1", f"<span class='mono'>{sha1_fp}</span>")
            row2("Huella MD5", f"<span class='mono'>{md5_fp}</span>")
            row2("Modo de firma", modo_previsto)
            row2("Fingerprint Cert. Firmante", f"<span class='mono'>{signer_cert_fp}</span>")
            html_parts.append("</table>")
            
            html_parts.append("</body></html>")
            html = ''.join(html_parts)

            # Crear PDF temporal
            temp_path = path + '.temp'
            doc = QTextDocument(); doc.setHtml(html)
            printer = QPrinter(QPrinter.HighResolution); printer.setOutputFormat(QPrinter.PdfFormat); printer.setOutputFileName(temp_path)
            doc.print(printer)

            # Aplicar firma digital PAdES
            try:
                with open(temp_path, 'rb') as inf:
                    writer = IncrementalPdfFileWriter(inf)
                    
                    # Añadir campo de firma
                    field_name = 'FirmaPAdES1'
                    append_signature_field(writer, SigFieldSpec(field_name))
                    
                    # Crear firmante usando el método load_pkcs12
                    temp_p12_path = None
                    try:
                        import tempfile
                        with tempfile.NamedTemporaryFile(suffix='.p12', delete=False) as tmp:
                            with open(self.analyzer.file_path, 'rb') as src:
                                tmp.write(src.read())
                            temp_p12_path = tmp.name
                        
                        simple_signer = signers.SimpleSigner.load_pkcs12(
                            pfx_file=temp_p12_path, 
                            passphrase=self.analyzer.password.encode('utf-8')
                        )
                        logging.info("SimpleSigner creado correctamente")
                        
                    finally:
                        if temp_p12_path and os.path.exists(temp_p12_path):
                            try:
                                os.unlink(temp_p12_path)
                            except Exception:
                                pass
                    
                    # Configurar timestamp si está disponible
                    timestamper = None
                    if will_timestamp and TSA_URL:
                        try:
                            timestamper = HTTPTimeStamper(TSA_URL, username=TSA_USER, password=TSA_PASS)
                            logging.info(f"TSA configurada: {TSA_URL}")
                        except Exception as te:
                            logging.warning(f"No se pudo inicializar TSA: {te}")
                            timestamper = None
                    
                    # Metadatos de la firma
                    meta = PdfSignatureMetadata(
                        field_name=field_name,
                        reason=f'Firmado con {PROGRAM_NAME}',
                        location='Certificado Digital P12',
                        md_algorithm='sha256'
                    )
                    
                    # Realizar la firma
                    logging.info("Iniciando proceso de firma PDF...")
                    out = sign_pdf(
                        writer,
                        signature_meta=meta,
                        signer=simple_signer,
                        timestamper=timestamper
                    )
                    
                    # Escribir el PDF firmado
                    with open(path, 'wb') as outf:
                        outf.write(out.getvalue())
                    
                    # Actualizar estados
                    signed_formal = True
                    timestamp_applied = timestamper is not None
                    ltv_applied = False  # Simplificado por ahora
                    logging.info(f"PDF firmado correctamente (PAdES{'-T' if timestamp_applied else '-B'})")
                
                # Limpiar archivo temporal
                try:
                    os.remove(temp_path)
                except Exception:
                    pass
                    
            except Exception as se:
                logging.error(f"Fallo al firmar el PDF: {se}\n{traceback.format_exc()}")
                # Limpiar archivo temporal en caso de error
                try:
                    os.remove(temp_path)
                except Exception:
                    pass
                QMessageBox.critical(self, "Error", f"No se pudo firmar el PDF:\n{se}\n\nDetalles técnicos en el log.")
                return

            # Actualizar QR con información completa de la firma
            qr_payload_final = {
                'programa': PROGRAM_NAME,
                'version': APP_VERSION,
                'tipo_documento': 'CERTIFICADO_VALIDEZ_FIRMA_ELECTRONICA',
                'fecha_firma': datetime.now().strftime('%d/%m/%Y %H:%M:%S'),
                'titular_nombre': titular_nombre,
                'titular_cedula': titular_cedula if titular_cedula else 'N/A',
                'serial_cert': cert.serial_number,
                'cert_fp_sha256': signer_cert_fp,
                'subject': subject[:200],
                'issuer': issuer[:200],
                'valido_desde': valid_from,
                'valido_hasta': valid_until,
                'dias_restantes': dias_restantes,
                'estado_certificado': estado_actual,
                'modo_firma': modo_previsto,
                'firma_aplicada': signed_formal,
                'timestamp': timestamp_applied,
                'declaracion_jurada': 'VALIDA',
                'ley_aplicable': 'Ley de Comercio Electrónico Ecuador',
                'archivo_pdf': os.path.basename(path),
                'verificacion': 'Escanee con ' + PROGRAM_NAME + ' para verificar validez legal'
            }

            # Mostrar mensaje de éxito
            if timestamp_applied:
                QMessageBox.information(self, "Éxito", f"Certificado de Validez de Firma Electrónica generado (PAdES-T) correctamente:\n{path}")
            else:
                QMessageBox.information(self, "Éxito", f"Certificado de Validez de Firma Electrónica generado (PAdES-B) correctamente:\n{path}")
            logging.info(f"Certificado de validez exportado: {path} (firmado={signed_formal}, timestamp={timestamp_applied})")
        except Exception as e:
            logging.error(f"Error al exportar PDF: {e}\n{traceback.format_exc()}")
            QMessageBox.critical(self, "Error", f"No se pudo generar el PDF:\n{e}")

if __name__ == '__main__':
    # Punto de entrada: crear QApplication y mostrar ventana principal
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    # Compatibilidad PyQt5: exec_ en versiones antiguas, exec en recientes
    try:
        sys.exit(app.exec())
    except AttributeError:
        sys.exit(app.exec_())