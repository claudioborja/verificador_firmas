# 🔐 Verificador de Firmas SOFTEC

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
6. **Distribución**: Usar documento generado como prueba legal

---

## 🏗 Compilación de Ejecutables

### 📊 Estado de Compilación

✅ **SISTEMA COMPLETADO**: Compilación automática para Windows, Linux y macOS

### 📁 Archivos de Compilación Incluidos

#### 🛠️ Scripts Principales
1. **`build_executable.py`** - Compilador profesional multi-plataforma
2. **`compilar_windows.bat`** - Instalador/compilador automático Windows
3. **`quick_build.bat`** - Compilación rápida Windows
4. **`quick_build.sh`** - Compilación rápida Linux/macOS

#### 📚 Archivos de Soporte
5. **`requirements-dev.txt`** - Dependencias de desarrollo y compilación
6. **Documentación completa** de compilación y distribución

### 🚀 Compilación Rápida

#### 🖥️ Para Windows

**Método 1: Compilador Automático (Recomendado)**
```batch
# Ejecutar como administrador - detecta Python automáticamente
.\compilar_windows.bat
```

**Características del script automático:**
- ✅ Detecta Python en múltiples ubicaciones
- ✅ Instala todas las dependencias automáticamente
- ✅ Compila ejecutable con icono y metadatos
- ✅ Crea instalador automático
- ✅ Genera documentación de distribución

**Método 2: Compilación Rápida**
```batch
# Compilación básica
.\quick_build.bat

# Especificar plataforma
.\quick_build.bat windows
```

#### 🐧 Para Linux

```bash
# Dar permisos de ejecución
chmod +x quick_build.sh

# Compilación para Linux
./quick_build.sh linux

# Compilación para todas las plataformas
./quick_build.sh all
```

**Preparación en Ubuntu/Debian:**
```bash
sudo apt update
sudo apt install python3-dev python3-pip python3-venv
```

#### 🍎 Para macOS

```bash
# Instalar Homebrew (si no está)
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"

# Instalar Python
brew install python

# Compilar
chmod +x quick_build.sh
./quick_build.sh macos
```

### ⚙️ Compilación Avanzada

```bash
# Instalar dependencias de desarrollo
pip install -r requirements-dev.txt

# Compilación específica por plataforma
python build_executable.py --platform windows --onefile
python build_executable.py --platform linux --onefile
python build_executable.py --platform macos --onefile

# Compilación multi-plataforma
python build_executable.py --platform all

# Con información de debug
python build_executable.py --platform windows --debug
```

### 📦 Archivos Generados

#### Estructura de Distribución
```
dist/
├── VerificadorFirmasSoftec_windows.exe    # Windows ejecutable
├── VerificadorFirmasSoftec_linux          # Linux ejecutable  
├── VerificadorFirmasSoftec.app/           # macOS aplicación
├── instalar_windows.bat                   # Instalador Windows
├── instalar_linux.sh                      # Instalador Linux
├── instalar_macos.sh                      # Instalador macOS
└── README_DISTRIBUCION.md                 # Documentación
```

#### Características de los Ejecutables

| Plataforma | Tamaño | Formato | Dependencias | Instalador |
|------------|--------|---------|--------------|------------|
| **Windows** | 80-100 MB | `.exe` | Ninguna | ✅ Automático |
| **Linux** | 85-110 MB | `binario` | Ninguna | ✅ Script bash |
| **macOS** | 90-120 MB | `.app` | Ninguna | ✅ Script shell |

### 🎯 Ventajas del Sistema de Compilación

1. **Automatización Completa**: Scripts que manejan todo el proceso
2. **Multi-plataforma**: Un proyecto, múltiples ejecutables
3. **Sin Dependencias**: Ejecutables completamente independientes
4. **Instaladores Incluidos**: Configuración automática en cada SO
5. **Detección Inteligente**: Encuentra Python automáticamente
6. **Metadatos Profesionales**: Iconos, versiones, información corporativa
7. **Documentación Automática**: README de distribución generado

---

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

### 🔄 Flujo de Datos

