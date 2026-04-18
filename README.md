# 🦅 FirewallFalcon — Bot de Telegram

Bot de administración remota para **FirewallFalcon Manager**, escrito en Rust.  
Gestiona usuarios SSH/VPN, protocolos y recursos del VPS desde Telegram — sin inundar el chat.

---

## ✨ Funciones

### 👤 Gestión de Usuarios
| Función | Descripción |
|---------|-------------|
| ✨ Crear | Nuevo usuario con contraseña y días de expiración |
| 🗑️ Eliminar | Eliminar usuario del sistema |
| 🔄 Renovar | Extender días de un usuario |
| 🔒 Bloquear | Bloquear acceso sin eliminar |
| 🔓 Desbloquear | Reactivar usuario bloqueado |
| ✏️ Editar | Cambiar contraseña o días de expiración |
| 📋 Listar | Ver todos los usuarios VPN registrados |
| 🔍 Ver Info | Detalles de un usuario (estado, expiry, conexiones) |
| 📱 Config Cliente | Datos de conexión para el cliente |
| ⏱️ Trial | Crear cuenta trial (1 día por defecto) |
| 📊 Bandwidth | Ver consumo de tráfico |
| 👥 Masivo | Crear múltiples usuarios con un prefijo |

### 🌐 VPN & Protocolos
| Función | Descripción |
|---------|-------------|
| ⚙️ Info Protocolos | Versiones, puertos y SSL activo |
| 📈 Tráfico | Top IPs conectadas y resumen de conexiones |
| 🚫 Anti-Torrent | Toggle bloqueo P2P vía iptables |
| 🔄 Restart servicios | Reiniciar Nginx + XRay/V2Ray |

### 🖥️ Recursos VPS
- CPU, RAM, Disco
- Tráfico de red (vnstat o /proc/net)
- Uptime y load average
- Conexiones activas

### 🔧 Servicios
- Estado de todos los servicios (Nginx, XRay, SSH, Dropbear, etc.)
- Restart individual o masivo

---

## 🚀 Instalación

### Requisitos
- Ubuntu/Debian con FirewallFalcon Manager ya instalado
- Acceso root
- Bot de Telegram creado en [@BotFather](https://t.me/BotFather)
- Tu ID de Telegram (pregúntale a [@userinfobot](https://t.me/userinfobot))

### Pasos

```bash
# 1. Sube los archivos a tu VPS (o clona el repo)
scp -r ffbot/ root@TU_IP:/root/

# 2. En el VPS, configura las credenciales
cd /root/ffbot
cp .env.example .env
nano .env
# → Pon tu TELEGRAM_BOT_TOKEN y ADMIN_IDS

# 3. Ejecuta el instalador
chmod +x setup.sh
bash setup.sh
```

El script instala Rust automáticamente si no está presente, compila el bot y crea un servicio systemd.

---

## ⚙️ Configuración (.env)

```env
TELEGRAM_BOT_TOKEN=123456789:ABCDEFabcdef...
ADMIN_IDS=123456789          # tu ID de Telegram
TRIAL_DAYS=1                 # días por defecto para cuentas trial
RUST_LOG=info                # nivel de logs
```

---

## 💬 Cómo funciona el chat limpio

El bot **nunca envía mensajes nuevos** para la navegación de menús.  
Siempre edita el **mismo mensaje** con los menús y resultados.  
Los mensajes que escribes (username, password, días) se **eliminan inmediatamente**.

El chat solo tendrá **1 mensaje permanente** del bot, que se actualiza en tiempo real.

---

## 🛠️ Comandos útiles

```bash
# Ver logs en tiempo real
journalctl -u ffbot -f

# Reiniciar el bot
systemctl restart ffbot

# Parar el bot
systemctl stop ffbot

# Ver estado
systemctl status ffbot
```

---

## 📁 Estructura

```
ffbot/
├── Cargo.toml        # Dependencias Rust
├── src/
│   └── main.rs       # Código fuente del bot
├── .env              # Configuración (token, admin IDs)
├── .env.example      # Plantilla de configuración
└── setup.sh          # Script de instalación
```

---

## 🔒 Seguridad

- Solo los IDs configurados en `ADMIN_IDS` pueden usar el bot
- Los mensajes con contraseñas se eliminan del chat inmediatamente
- El bot corre en el servidor con acceso root — protege bien tu token

---

🦅 *FirewallFalcon Bot — Simple. Poderoso. Limpio.*
