# 🔐 Verificador de Firmas SOFTEC

![Versión](https://img.shields.io/badge/versión-v3.0-blue)
![PyQt5](https://img.shields.io/badge/PyQt5-5.15+-green)
![Python](https://img.shields.io/badge/Python-3.8+-yellow)
![Licencia](https://img.shields.io/badge/licencia-MIT-red)
![Estado](https://img.shields.io/badge/estado-COMPLETADO-brightgreen)

## ¿Qué es?

**Verificador de Firmas SOFTEC** es una aplicación de escritorio que analiza certificados digitales P12/PFX y genera certificados de validez legal con firma digital.

## ¿Cómo funciona?

### 1. Instalación
```bash
# Instalar dependencias
pip install -r requirements.txt

# Ejecutar aplicación
python main.py
```

### 2. Uso
1. **Seleccionar certificado**: Cargar archivo `.p12` o `.pfx` e ingresar contraseña
2. **Analizar**: Revisar información del certificado en las pestañas disponibles
3. **Exportar PDF**: Generar certificado de validez legal con firma digital

### 3. Funcionalidades
- ✅ Análisis completo de certificados digitales PKCS#12/PFX
- ✅ Generación de certificados de validez legal
- ✅ Firma digital PAdES integrada en documentos PDF
- ✅ Interfaz gráfica intuitiva con PyQt5



## 🏗 Arquitectura Técnica

### 🔧 Componentes Principales

```
┌─────────────────────────────────────────┐
│              Interfaz PyQt5             │
├─────────────────────────────────────────┤
│          CertificateAnalyzer            │
├─────────────────────────────────────────┤
│    cryptography │ pyHanko │ qrcode     │
├─────────────────────────────────────────┤
│         PKCS#12 │ PAdES │ QR           │
└─────────────────────────────────────────┘
```

### 📚 Librerías Fundamentales

#### 🔐 cryptography (v41.0+)
- **Propósito**: Manejo completo de certificados X.509 y PKCS#12
- **Funciones**: Carga, parsing, validación, análisis criptográfico
- **Algoritmos**: RSA, ECDSA, SHA-256, AES, verificación de cadenas

#### 📋 pyHanko (v0.25+)
- **Propósito**: Firma digital profesional de PDFs
- **Estándar**: PAdES-B (PDF Advanced Electronic Signatures)
- **Características**: Firma incremental, metadatos, timestamps opcionales

#### 🖥 PyQt5 (v5.15+)
- **Propósito**: Interfaz gráfica profesional multiplataforma
- **Componentes**: Ventanas, pestañas, diálogos, impresión PDF
- **Tema**: Diseño moderno personalizado con CSS

#### 📱 qrcode[pil] (v7.4+)
- **Propósito**: Generación de códigos QR con información completa
- **Formato**: PNG con datos JSON estructurados
- **Integración**: Base64 embebido en HTML/PDF

---

## 📥 Descarga Directa

[![Descargar Ejecutable](https://img.shields.io/badge/Descargar-Ejecutable%20Windows-blue?style=for-the-badge&logo=download)](https://github.com/claudioborja/verificador_firmas/raw/refs/heads/main/VerificadorFirmasSoftec.exe)

**VerificadorFirmasSoftec.exe** - Versión completa sin necesidad de Python instalado