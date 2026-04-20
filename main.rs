// ═══════════════════════════════════════════════════════════════
//  🦅 FirewallFalcon Manager — Telegram Bot  v2.0
//  Gestiona usuarios SSH/VPN, protocolos y recursos del VPS
//  Corre directamente en el VPS con FirewallFalcon instalado
// ═══════════════════════════════════════════════════════════════

use std::{collections::HashMap, process::Command, sync::Arc};
use tokio::sync::Mutex;
use teloxide::{
    prelude::*,
    types::{InlineKeyboardButton, InlineKeyboardMarkup, MessageId, ParseMode},
};
use chrono::{Local, Duration};
use rand::distr::Alphanumeric;
use rand::RngExt;

// ──────────────────────────────────────────────────────────────
//  TIPOS & ESTADO
// ──────────────────────────────────────────────────────────────

type Db  = Arc<Mutex<HashMap<ChatId, Session>>>;
type Res = Result<(), Box<dyn std::error::Error + Send + Sync>>;

/// Estado del flujo de entrada para cada chat
#[derive(Debug, Clone, Default, PartialEq)]
enum State {
    #[default]
    Idle,
    // ── Crear usuario (4 pasos) ─────────────────────────────
    CreateUser1,    // username
    CreateUser2,    // password
    CreateUser3,    // días
    CreateUser4,    // límite de conexiones
    // ── Acciones simples (1 input) ──────────────────────────
    DeleteUser,
    LockUser,
    UnlockUser,
    ViewUser,
    ConfigUser,
    TrialUser,
    BandwidthUser,
    // ── Renovar (2 pasos) ───────────────────────────────────
    RenewUser1,     // username
    RenewUser2,     // días
    // ── Editar usuario (multi-opción) ───────────────────────
    EditUser1,      // username
    EditUserChoice, // esperando callback (botón)
    EditUserPass,   // nueva contraseña
    EditUserDays,   // nuevos días
    EditUserLimit,  // nuevo límite de conexiones
    // ── Creación masiva (3 pasos) ───────────────────────────
    BulkUser1,      // prefijo
    BulkUser2,      // cantidad
    BulkUser3,      // días
}

/// Sesión por chat: almacena el mensaje "pantalla" y el flujo activo
#[derive(Debug, Clone, Default)]
struct Session {
    screen_id: Option<MessageId>,
    state:     State,
    tmp_user:  Option<String>,
    tmp_pass:  Option<String>,
    tmp_count: Option<u32>,
}

// ──────────────────────────────────────────────────────────────
//  CONSTANTES — rutas FirewallFalcon
// ──────────────────────────────────────────────────────────────

const DB_FILE:    &str = "/etc/firewallfalcon/users.db";
const BW_DIR:     &str = "/etc/firewallfalcon/bandwidth";
const HAPROXY_CFG:&str = "/etc/haproxy/haproxy.cfg";
const DNSTT_CFG:  &str = "/etc/firewallfalcon/dnstt_info.conf";
const FALCON_CFG: &str = "/etc/firewallfalcon/falconproxy_config.conf";
const ZIVPN_CFG:  &str = "/etc/zivpn/config.json";
const SSL_CERT:   &str = "/etc/firewallfalcon/ssl/firewallfalcon.pem";

// ──────────────────────────────────────────────────────────────
//  SEGURIDAD — solo admins autorizados
// ──────────────────────────────────────────────────────────────

fn is_admin(user_id: i64) -> bool {
    std::env::var("ADMIN_IDS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|s| s.trim().parse::<i64>().ok())
        .any(|id| id == user_id)
}

// ──────────────────────────────────────────────────────────────
//  EJECUCIÓN DE COMANDOS SHELL
// ──────────────────────────────────────────────────────────────

fn sh(cmd: &str) -> Result<String, String> {
    let out = Command::new("bash")
        .arg("-c")
        .arg(cmd)
        .output()
        .map_err(|e| e.to_string())?;

    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();

    if out.status.success() {
        Ok(stdout)
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

// ──────────────────────────────────────────────────────────────
//  HELPERS DE LA BASE DE DATOS (users.db)
//  Formato: username|password|expiry|limit|created_date
// ──────────────────────────────────────────────────────────────

fn db_get_limit(username: &str) -> u32 {
    if let Ok(content) = std::fs::read_to_string(DB_FILE) {
        for line in content.lines() {
            let parts: Vec<&str> = line.splitn(6, '|').collect();
            if parts.first().copied() == Some(username) && parts.len() >= 4 {
                return parts[3].trim().parse().unwrap_or(2);
            }
        }
    }
    2 // default
}

fn db_add_user(username: &str, password: &str, days: u32, limit: u32) {
    let expiry  = (Local::now() + Duration::days(days as i64)).format("%Y-%m-%d").to_string();
    let created = Local::now().format("%Y-%m-%d").to_string();
    let db = DB_FILE;
    let cmd = format!(
        "grep -q '^{username}|' {db} 2>/dev/null || \
         printf '%s\\n' '{username}|{password}|{expiry}|{limit}|{created}' >> {db} 2>/dev/null; true"
    );
    sh(&cmd).ok();
}

fn db_remove_user(username: &str) {
    let db = DB_FILE;
    let cmd = format!("sed -i '/^{username}|/d' {db} 2>/dev/null; true");
    sh(&cmd).ok();
}

fn db_set_limit(username: &str, limit: u32) {
    let db = DB_FILE;
    let cmd = format!(
        "awk -F'|' -v u='{username}' -v l='{limit}' \
        'BEGIN{{OFS=\"|\"}} $1==u && NF>=4{{$4=l; print; next}} {{print}}' \
        {db} > /tmp/_ff_tmp && mv /tmp/_ff_tmp {db} 2>/dev/null; true"
    );
    sh(&cmd).ok();
    // Recargar limiter
    sh("systemctl reload-or-restart firewallfalcon-limiter 2>/dev/null; true").ok();
}

fn db_update_expiry(username: &str, expiry: &str) {
    let db = DB_FILE;
    let cmd = format!(
        "awk -F'|' -v u='{username}' -v e='{expiry}' \
        'BEGIN{{OFS=\"|\"}} $1==u && NF>=3{{$3=e; print; next}} {{print}}' \
        {db} > /tmp/_ff_tmp && mv /tmp/_ff_tmp {db} 2>/dev/null; true"
    );
    sh(&cmd).ok();
}

fn db_update_pass(username: &str, password: &str) {
    let db = DB_FILE;
    let cmd = format!(
        "awk -F'|' -v u='{username}' -v p='{password}' \
        'BEGIN{{OFS=\"|\"}} $1==u && NF>=2{{$2=p; print; next}} {{print}}' \
        {db} > /tmp/_ff_tmp && mv /tmp/_ff_tmp {db} 2>/dev/null; true"
    );
    sh(&cmd).ok();
}

// ──────────────────────────────────────────────────────────────
//  GESTIÓN DE USUARIOS SSH / VPN
// ──────────────────────────────────────────────────────────────

fn user_create(username: &str, password: &str, days: u32, limit: u32) -> String {
    let expiry = (Local::now() + Duration::days(days as i64)).format("%Y-%m-%d").to_string();
    let cmd = format!(
        "id {username} &>/dev/null && echo 'USR_EXISTS' && exit 1; \
         useradd -e {expiry} -s /bin/false -M {username} 2>&1 && \
         echo '{username}:{password}' | chpasswd 2>&1 && echo 'CREADO_OK'"
    );
    match sh(&cmd) {
        Ok(o) if o.contains("CREADO_OK") => {
            db_add_user(username, password, days, limit);
            format!(
                "✅ <b>Usuario creado exitosamente</b>\n\
                 ══════════════════════════\n\
                 👤 Usuario:    <code>{username}</code>\n\
                 🔑 Contraseña: <code>{password}</code>\n\
                 📅 Expira:     <code>{expiry}</code>\n\
                 🔗 Límite:     <code>{limit}</code> conexión(es)"
            )
        }
        Ok(o) if o.contains("USR_EXISTS") =>
            format!("⚠️ El usuario <code>{username}</code> ya existe."),
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ Error al crear usuario:\n<code>{e}</code>"),
    }
}

fn user_delete(username: &str) -> String {
    sh(&format!("pkill -u {username} 2>/dev/null; true")).ok();
    match sh(&format!("userdel -r {username} 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") => {
            db_remove_user(username);
            format!("🗑️ Usuario <code>{username}</code> eliminado.\n<i>Sesiones cerradas y archivos eliminados.</i>")
        }
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ {e}"),
    }
}

fn user_lock(username: &str) -> String {
    sh(&format!("pkill -u {username} 2>/dev/null; true")).ok();
    match sh(&format!("passwd -l {username} 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") =>
            format!("🔒 <code>{username}</code> bloqueado.\n<i>Sesiones activas terminadas.</i>"),
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ {e}"),
    }
}

fn user_unlock(username: &str) -> String {
    match sh(&format!("passwd -u {username} 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") =>
            format!("🔓 <code>{username}</code> desbloqueado."),
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ {e}"),
    }
}

fn user_renew(username: &str, days: u32) -> String {
    let expiry = (Local::now() + Duration::days(days as i64)).format("%Y-%m-%d").to_string();
    match sh(&format!("chage -E {expiry} {username} 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") => {
            db_update_expiry(username, &expiry);
            format!(
                "🔄 <b>Usuario renovado</b>\n\
                 ══════════════════════════\n\
                 👤 Usuario:       <code>{username}</code>\n\
                 📅 Nueva expira:  <code>{expiry}</code>\n\
                 ⏳ Días agregados: <code>{days}</code>"
            )
        }
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ {e}"),
    }
}

fn user_change_pass(username: &str, password: &str) -> String {
    match sh(&format!("echo '{username}:{password}' | chpasswd 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") => {
            db_update_pass(username, password);
            format!("✅ Contraseña de <code>{username}</code> actualizada.")
        }
        Ok(o)  => format!("⚠️ {o}"),
        Err(e) => format!("❌ {e}"),
    }
}

fn user_set_limit(username: &str, limit: u32) -> String {
    db_set_limit(username, limit);
    format!("🔗 Límite de <code>{username}</code> actualizado a <code>{limit}</code> conexión(es).")
}

fn user_view(username: &str) -> String {
    if sh(&format!("id {username} 2>/dev/null")).is_err() {
        return format!("❌ Usuario <code>{username}</code> no encontrado.");
    }

    let chage = sh(&format!("chage -l {username} 2>/dev/null")).unwrap_or_default();

    let lock_raw = sh(&format!("passwd -S {username} 2>/dev/null | awk '{{print $2}}'"))
        .unwrap_or_default();
    let status = match lock_raw.trim() {
        "L"  => "🔒 Bloqueado",
        "P"  => "🟢 Activo",
        "NP" => "⚠️ Sin contraseña",
        _    => "⚪ Desconocido",
    };

    let expiry = chage.lines()
        .find(|l| l.contains("Account expires"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Nunca".into());

    let pass_exp = chage.lines()
        .find(|l| l.contains("Password expires"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Nunca".into());

    let sessions = sh(&format!("who 2>/dev/null | grep -c '^{username} ' || echo 0"))
        .unwrap_or_else(|_| "0".into());

    let tcp_conns = sh(&format!(
        "ss -tnp 2>/dev/null | grep -c '\"{username}\"' || echo 0"
    )).unwrap_or_else(|_| "0".into());

    let limit = db_get_limit(username);

    let bw_dir  = BW_DIR;
    let bw = sh(&format!("cat {bw_dir}/{username} 2>/dev/null | head -3"))
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Sin datos".into());

    format!(
        "👤 <b>Info de Usuario</b>\n\
         ══════════════════════════\n\
         🏷  Usuario:     <code>{username}</code>\n\
         📌 Estado:      {status}\n\
         ──────────────────────────\n\
         📅 Expira:      <code>{expiry}</code>\n\
         🔑 Pass expira: <code>{pass_exp}</code>\n\
         ──────────────────────────\n\
         🔌 Sesiones:   <code>{sessions}</code>\n\
         🌐 TCP activas: <code>{tcp_conns}</code>\n\
         🔗 Límite:      <code>{limit}</code> conexión(es)\n\
         ──────────────────────────\n\
         📊 Bandwidth:\n<code>{bw}</code>"
    )
}

fn user_list() -> String {
    let out = sh(
        "awk -F: '($7==\"/bin/false\"||$7==\"/usr/sbin/nologin\")&&$3>=1000{print $1}' \
         /etc/passwd | sort"
    ).unwrap_or_default();

    if out.is_empty() {
        return "📋 No hay usuarios VPN registrados.".to_string();
    }

    let mut result = String::from("📋 <b>Usuarios Registrados</b>\n══════════════════════════\n");
    let mut count = 0usize;

    for user in out.lines().take(30) {
        let lock = sh(&format!("passwd -S {user} 2>/dev/null | awk '{{print $2}}'"))
            .unwrap_or_default();
        let icon = match lock.trim() { "L" => "🔒", "P" => "🟢", _ => "⚪" };

        let expiry = sh(&format!(
            "chage -l {user} 2>/dev/null | grep 'Account expires' | cut -d: -f2"
        )).unwrap_or_else(|_| " ?".into());

        let sessions = sh(&format!("who 2>/dev/null | grep -c '^{user} ' || echo 0"))
            .unwrap_or_else(|_| "0".into());

        count += 1;
        result.push_str(&format!(
            "{icon} <code>{user}</code>\n    📅{} 🔌{}\n",
            expiry.trim(), sessions.trim()
        ));
    }

    let total = out.lines().count();
    result.push_str(&format!("\n──────────────────────────\n<i>Mostrando {count}/{total} usuarios</i>"));
    result
}

fn user_bandwidth(username: &str) -> String {
    let bw_dir = BW_DIR;
    if let Ok(bw) = sh(&format!("cat {bw_dir}/{username} 2>/dev/null")) {
        if !bw.is_empty() {
            return format!(
                "📊 <b>Bandwidth — <code>{username}</code></b>\n\
                 ══════════════════════════\n{bw}"
            );
        }
    }
    let gen = sh(
        "cat /proc/net/dev 2>/dev/null | \
         awk 'NR>2{{rx+=$2;tx+=$10}} END{{printf \"↓ RX: %.2f MB\\n↑ TX: %.2f MB\",rx/1048576,tx/1048576}}'"
    ).unwrap_or_else(|_| "No disponible".into());

    format!(
        "📊 <b>Bandwidth — <code>{username}</code></b>\n\
         ══════════════════════════\n{gen}\n\
         <i>Sin datos específicos por usuario.</i>"
    )
}

fn user_config(username: &str) -> String {
    let host = sh(
        "curl -s --max-time 4 ifconfig.me 2>/dev/null || hostname -I | awk '{print $1}'"
    ).unwrap_or_else(|_| "TU_IP".into());

    let ssh_port = sh(
        "grep -E '^Port ' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -1"
    ).unwrap_or_else(|_| "22".into());

    let drop_port = sh(
        "ss -tlnp 2>/dev/null | awk '/dropbear/{print $4}' | cut -d: -f2 | head -1"
    ).unwrap_or_else(|_| "—".into());

    let nginx_http = sh(
        "ss -tlnp 2>/dev/null | awk '/nginx/{print $4}' | cut -d: -f2 | sort -un | \
         grep -v '^443$' | head -1"
    ).unwrap_or_else(|_| "80".into());

    let nginx_tls = sh(
        "ss -tlnp 2>/dev/null | awk '/nginx/{print $4}' | cut -d: -f2 | grep '^443$' | head -1"
    ).unwrap_or_else(|_| "443".into());

    format!(
        "📱 <b>Config Cliente — <code>{username}</code></b>\n\
         ══════════════════════════\n\
         🖥  Host IP:      <code>{host}</code>\n\
         ──────────────────────────\n\
         🔵 SSH:          <code>{host}:{ssh_port}</code>\n\
         🔵 Dropbear:     <code>{host}:{drop_port}</code>\n\
         🟢 HTTP (Nginx): <code>{host}:{nginx_http}</code>\n\
         🔒 TLS  (Nginx): <code>{host}:{nginx_tls}</code>\n\
         ──────────────────────────\n\
         👤 Usuario:  <code>{username}</code>\n\
         <i>Usa estas credenciales en HTTP Custom / KPN Tunnel.</i>"
    )
}

fn user_trial(username: &str) -> String {
    let days: u32 = std::env::var("TRIAL_DAYS").unwrap_or_else(|_| "1".into())
        .parse().unwrap_or(1);
    let limit: u32 = std::env::var("TRIAL_LIMIT").unwrap_or_else(|_| "1".into())
        .parse().unwrap_or(1);
    let pass: String = rand::rng()
        .sample_iter(Alphanumeric).take(10).map(char::from).collect();
    user_create(username, &pass, days, limit)
}

fn user_bulk(prefix: &str, count: u32, days: u32) -> String {
    let expiry = (Local::now() + Duration::days(days as i64)).format("%Y-%m-%d").to_string();
    let mut ok = 0u32;
    let mut lines: Vec<String> = Vec::new();

    for i in 1..=count.min(20) {
        let user = format!("{prefix}{i:02}");
        let pass: String = rand::rng()
            .sample_iter(Alphanumeric).take(8).map(char::from).collect();
        let cmd = format!(
            "useradd -e {expiry} -s /bin/false -M {user} 2>&1 && \
             echo '{user}:{pass}' | chpasswd 2>&1 && echo OK_{user}"
        );
        if sh(&cmd).map(|o| o.contains(&format!("OK_{user}"))).unwrap_or(false) {
            db_add_user(&user, &pass, days, 2);
            ok += 1;
            lines.push(format!("🟢 <code>{user}</code>  🔑 <code>{pass}</code>"));
        } else {
            lines.push(format!("⚫ <code>{user}</code>  (ya existe o error)"));
        }
    }

    format!(
        "👥 <b>Creación Masiva</b>\n\
         ══════════════════════════\n\
         ✅ {ok}/{count} usuarios creados\n\
         📅 Expiración: <code>{expiry}</code>\n\
         ══════════════════════════\n{}",
        lines.join("\n")
    )
}

// ──────────────────────────────────────────────────────────────
//  INFORMACIÓN DEL VPS
// ──────────────────────────────────────────────────────────────

/// Genera una barra de progreso Unicode alineada
/// Ejemplo: ████████████░░░░░░░░  60%
fn make_bar(pct: f64, width: usize) -> String {
    let clamped  = pct.clamp(0.0, 100.0);
    let filled   = ((clamped / 100.0) * width as f64).round() as usize;
    let filled   = filled.min(width);
    let empty    = width - filled;
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

/// Pantalla de bienvenida /start e Inicio — recursos con barras, formato compacto
fn welcome_screen() -> String {
    // CPU
    let cpu_pct: f64 = sh(
        "top -bn1 2>/dev/null | grep '%Cpu' | awk '{printf \"%.1f\", 100-$8}'"
    ).unwrap_or_else(|_| "0".into()).trim().parse().unwrap_or(0.0);
    // RAM: "used_MB total_MB"
    let ram_raw = sh(
        "free -m 2>/dev/null | awk 'NR==2{printf \"%d %d\",$3,$2}'"
    ).unwrap_or_else(|_| "0 1".into());
    let rp: Vec<f64> = ram_raw.split_whitespace().filter_map(|s| s.parse().ok()).collect();
    let (rused, rtotal) = if rp.len() >= 2 { (rp[0], rp[1]) } else { (0.0, 1.0) };
    let ram_pct = (rused / rtotal * 100.0).clamp(0.0, 100.0);
    // Disco: "pct used total"
    let disk_raw = sh(
        "df -h / 2>/dev/null | awk 'NR==2{gsub(/%/,\"\",$5);printf \"%s %s %s\",$5,$3,$2}'"
    ).unwrap_or_else(|_| "0 0G 1G".into());
    let dp: Vec<&str> = disk_raw.splitn(3, ' ').collect();
    let disk_pct: f64    = dp.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let disk_u: &str     = dp.get(1).copied().unwrap_or("?");
    let disk_t: &str     = dp.get(2).copied().unwrap_or("?");
    // Usuarios / conexiones
    let vpn_n  = sh("awk -F: '($7==\"/bin/false\"||$7==\"/usr/sbin/nologin\")&&$3>=1000{c++} END{print c+0}' /etc/passwd 2>/dev/null").unwrap_or_else(|_| "0".into());
    let ssh_n  = sh("who 2>/dev/null | wc -l").unwrap_or_else(|_| "0".into());
    let tcp_n  = sh("ss -tn 2>/dev/null | grep -c ESTAB || echo 0").unwrap_or_else(|_| "0".into());
    let uptime = sh("uptime -p 2>/dev/null | sed 's/up //'").unwrap_or_else(|_| "N/A".into());
    let load   = sh("awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null").unwrap_or_else(|_| "N/A".into());
    // Barras (15 bloques)
    const W: usize = 15;
    let cb = make_bar(cpu_pct, W);
    let rb = make_bar(ram_pct, W);
    let db = make_bar(disk_pct, W);
    format!(
        "🦅 <b>FirewallFalcon Manager</b> <code>v2.0</code>\n\
         ══════════════════════════════\n\
         ⚙️ CPU  <code>[{cb}]</code> <b>{cpu_pct:.1}%</b>\n\
         💾 RAM  <code>[{rb}]</code> <b>{ram_pct:.0}%</b> <code>{:.1}/{:.1}GB</code>\n\
         💿 Disk <code>[{db}]</code> <b>{disk_pct:.0}%</b> <code>{disk_u}/{disk_t}</code>\n\
         ──────────────────────────────\n\
         👥 VPN <code>{}</code>  🔐 SSH <code>{}</code>  🔌 TCP <code>{}</code>\n\
         ⏰ <code>{}</code>  📊 load <code>{}</code>\n\
         ══════════════════════════════\n\
         Selecciona una sección:",
        rused / 1024.0, rtotal / 1024.0,
        vpn_n.trim(), ssh_n.trim(), tcp_n.trim(),
        uptime.trim(), load.trim()
    )
}

fn vps_full_stats() -> String {
    // CPU
    let cpu_pct: f64 = sh(
        "top -bn1 2>/dev/null | grep '%Cpu' | awk '{printf \"%.1f\", 100-$8}'"
    ).unwrap_or_else(|_| "0".into()).trim().parse().unwrap_or(0.0);
    let cpu_cores = sh("nproc 2>/dev/null").unwrap_or_else(|_| "?".into());

    // RAM: "used_MB total_MB free_MB"
    let ram_raw = sh(
        "free -m 2>/dev/null | awk 'NR==2{printf \"%d %d %d\",$3,$2,$4}'"
    ).unwrap_or_else(|_| "0 1 0".into());
    let rp: Vec<f64> = ram_raw.split_whitespace().filter_map(|s| s.parse().ok()).collect();
    let (rused, rtotal, rfree) = if rp.len() >= 3 { (rp[0], rp[1], rp[2]) } else { (0.0, 1.0, 0.0) };
    let ram_pct = (rused / rtotal * 100.0).clamp(0.0, 100.0);

    // SWAP: "used_MB total_MB"
    let swap_raw = sh(
        "free -m 2>/dev/null | awk 'NR==3{printf \"%d %d\",$3,$2}'"
    ).unwrap_or_else(|_| "0 0".into());
    let sp: Vec<f64> = swap_raw.split_whitespace().filter_map(|s| s.parse().ok()).collect();
    let (sused, stotal) = if sp.len() >= 2 { (sp[0], sp[1]) } else { (0.0, 0.0) };
    let swap_pct = if stotal > 0.0 { (sused / stotal * 100.0).clamp(0.0, 100.0) } else { 0.0 };

    // DISCO: "pct used total avail"
    let disk_raw = sh(
        "df -h / 2>/dev/null | awk 'NR==2{gsub(/%/,\"\",$5);printf \"%s %s %s %s\",$5,$3,$2,$4}'"
    ).unwrap_or_else(|_| "0 0G 1G 1G".into());
    let dp: Vec<&str> = disk_raw.splitn(4, ' ').collect();
    let disk_pct: f64  = dp.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let disk_u: &str   = dp.get(1).copied().unwrap_or("?");
    let disk_t: &str   = dp.get(2).copied().unwrap_or("?");
    let disk_av: &str  = dp.get(3).copied().unwrap_or("?");

    // RED — tráfico acumulado (RX/TX desde boot)
    let net = sh(
        "cat /proc/net/dev 2>/dev/null | \
         awk 'NR>2{rx+=$2;tx+=$10} END{printf \"↓%.2fGB ↑%.2fGB\",rx/1073741824,tx/1073741824}'"
    ).unwrap_or_else(|_| "N/A".into());
    // Interfaz principal + velocidad actual (bytes/s en 1 seg)
    let iface = sh(
        "ip route 2>/dev/null | awk '/^default/{print $5}' | head -1"
    ).unwrap_or_else(|_| "eth0".into());
    let iface = iface.trim().to_string();
    let net_speed = sh(&format!(
        "RX1=$(cat /proc/net/dev 2>/dev/null | awk '/{iface}/{{print $2}}'); \
         TX1=$(cat /proc/net/dev 2>/dev/null | awk '/{iface}/{{print $10}}'); \
         sleep 1; \
         RX2=$(cat /proc/net/dev 2>/dev/null | awk '/{iface}/{{print $2}}'); \
         TX2=$(cat /proc/net/dev 2>/dev/null | awk '/{iface}/{{print $10}}'); \
         echo \"$(( (RX2-RX1)/1024 ))KB/s ↑$(( (TX2-TX1)/1024 ))KB/s\""
    )).unwrap_or_else(|_| "N/A".into());

    // PROCESOS
    let procs = sh("ps aux --no-headers 2>/dev/null | wc -l").unwrap_or_else(|_| "?".into());

    // CONEXIONES
    let estab     = sh("ss -tn 2>/dev/null | grep -c ESTAB || echo 0").unwrap_or_else(|_| "0".into());
    let time_wait = sh("ss -tn 2>/dev/null | grep -c TIME-WAIT || echo 0").unwrap_or_else(|_| "0".into());
    let ssh_s     = sh("who 2>/dev/null | wc -l").unwrap_or_else(|_| "0".into());
    let vpn_n     = sh(
        "awk -F: '($7==\"/bin/false\"||$7==\"/usr/sbin/nologin\")&&$3>=1000{c++} END{print c+0}' /etc/passwd 2>/dev/null"
    ).unwrap_or_else(|_| "0".into());

    // UPTIME / LOAD
    let uptime = sh("uptime -p 2>/dev/null | sed 's/up //'").unwrap_or_else(|_| "N/A".into());
    let load   = sh("awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null").unwrap_or_else(|_| "N/A".into());

    // BARRAS (15 bloques)
    const W: usize = 15;
    let cb  = make_bar(cpu_pct,  W);
    let rb  = make_bar(ram_pct,  W);
    let sb  = make_bar(swap_pct, W);
    let db  = make_bar(disk_pct, W);

    format!(
        "🖥 <b>Recursos del VPS</b>\n\
         ══════════════════════════\n\
         ⚙️ CPU  <code>[{cb}]</code> <b>{cpu_pct:.1}%</b>  <code>{} núcleos</code>\n\
         💾 RAM  <code>[{rb}]</code> <b>{ram_pct:.0}%</b>  <code>{:.1}/{:.1}GB</code>  libre <code>{:.1}GB</code>\n\
         🔄 SWAP <code>[{sb}]</code> <b>{swap_pct:.0}%</b>  <code>{:.0}/{:.0}MB</code>\n\
         💿 Disk <code>[{db}]</code> <b>{disk_pct:.0}%</b>  <code>{disk_u}/{disk_t}</code>  libre <code>{disk_av}</code>\n\
         ──────────────────────────\n\
         🌐 Red <code>{net}</code>  <code>{iface}</code>\n\
         📶 Vel  ↓<code>{}</code>\n\
         ──────────────────────────\n\
         👥 VPN <code>{}</code>  🔐 SSH <code>{}</code>  🔀 Proc <code>{}</code>\n\
         🔌 ESTAB <code>{}</code>  ⏳ TW <code>{}</code>\n\
         ──────────────────────────\n\
         ⏰ <code>{}</code>\n\
         📊 load <code>{}</code>",
        cpu_cores.trim(),
        rused / 1024.0, rtotal / 1024.0, rfree / 1024.0,
        sused, stotal,
        net_speed.trim(),
        vpn_n.trim(), ssh_s.trim(), procs.trim(),
        estab.trim(), time_wait.trim(),
        uptime.trim(),
        load.trim()
    )
}

// ──────────────────────────────────────────────────────────────
//  ESTADO DE SERVICIOS — todos los servicios de FirewallFalcon
// ──────────────────────────────────────────────────────────────

fn services_status() -> String {
    struct Svc {
        name:  &'static str,
        label: &'static str,
        group: u8,
    }

    let svcs = [
        Svc { name: "ssh",                       label: "SSH",               group: 1 },
        Svc { name: "dropbear",                  label: "Dropbear",          group: 1 },
        Svc { name: "nginx",                     label: "Nginx",             group: 2 },
        Svc { name: "haproxy",                   label: "HAProxy",           group: 2 },
        Svc { name: "xray",                      label: "XRay",              group: 3 },
        Svc { name: "v2ray",                     label: "V2Ray",             group: 3 },
        Svc { name: "falconproxy",               label: "FalconProxy",       group: 3 },
        Svc { name: "zivpn",                     label: "ZiVPN",             group: 3 },
        Svc { name: "badvpn",                    label: "BadVPN",            group: 4 },
        Svc { name: "udpgw",                     label: "UDP Gateway",       group: 4 },
        Svc { name: "dnstt",                     label: "DNSTT",             group: 4 },
        Svc { name: "fail2ban",                  label: "Fail2Ban",          group: 5 },
        Svc { name: "firewallfalcon-limiter",    label: "Conn. Limiter",     group: 5 },
        Svc { name: "firewallfalcon-bandwidth",  label: "BW Monitor",        group: 5 },
    ];

    let headers = [
        "",
        "📡 <b>ACCESO REMOTO</b>",
        "🌐 <b>PROXY & WEB</b>",
        "⚡ <b>VPN & TÚNELES</b>",
        "📶 <b>DNS & UDP</b>",
        "🛡️ <b>SEGURIDAD</b>",
    ];

    let mut out = String::from("🔧 <b>Estado de Servicios</b>\n══════════════════════════\n");
    let mut cur_group = 0u8;

    for s in &svcs {
        if s.group != cur_group {
            cur_group = s.group;
            out.push_str(&format!("\n{}\n", headers[cur_group as usize]));
        }
        let active = sh(&format!("systemctl is-active {} 2>/dev/null", s.name))
            .map(|r| r.trim() == "active")
            .unwrap_or(false);
        let icon = if active { "🟢" } else { "⚫" };
        let txt  = if active { "activo  " } else { "inactivo" };
        out.push_str(&format!("  {icon} {:<14} <i>{txt}</i>\n", s.label));
    }
    out
}

fn service_restart(svc: &str) -> String {
    match sh(&format!("systemctl restart {svc} 2>&1 && echo OK")) {
        Ok(o) if o.contains("OK") => format!("  🔄 <b>{svc}</b> — reiniciado ✅"),
        Ok(o)  => format!("  ⚠️ <b>{svc}</b> — {o}"),
        Err(e) => format!("  ❌ <b>{svc}</b> — {e}"),
    }
}

// ──────────────────────────────────────────────────────────────
//  INFORMACIÓN DE PROTOCOLOS — lee configs reales
// ──────────────────────────────────────────────────────────────

fn proto_info() -> String {
    // SSH
    let ssh_port = sh(
        "grep -E '^Port ' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -1"
    ).unwrap_or_else(|_| "22".into());

    // Dropbear
    let drop_port = sh(
        "ss -tlnp 2>/dev/null | awk '/dropbear/{print $4}' | cut -d: -f2 | head -1"
    ).unwrap_or_else(|_| "—".into());

    // Nginx
    let nginx_ports = sh(
        "ss -tlnp 2>/dev/null | awk '/nginx/{print $4}' | cut -d: -f2 | sort -un | \
         tr '\n' ' ' | sed 's/ $//' || echo '—'"
    ).unwrap_or_else(|_| "—".into());

    // HAProxy
    let haproxy_ports = sh(&format!(
        "grep -E '^\\s*(bind|frontend)' {HAPROXY_CFG} 2>/dev/null | \
         grep -oE ':[0-9]+' | tr -d ':' | sort -un | tr '\n' ' ' | sed 's/ $//' || \
         ss -tlnp 2>/dev/null | awk '/haproxy/{{print $4}}' | cut -d: -f2 | sort -un | tr '\n' ' '"
    )).unwrap_or_else(|_| "—".into());

    // XRay / V2Ray versión
    let xray_ver = sh(
        "xray version 2>/dev/null | awk 'NR==1{print $1,$2}' || \
         v2ray version 2>/dev/null | awk 'NR==1{print $1,$2}'"
    ).unwrap_or_else(|_| "No instalado".into());

    // FalconProxy puerto
    let falcon_port = sh(&format!(
        "grep -iE '^(port|Port|PORT)' {FALCON_CFG} 2>/dev/null | \
         awk -F'[=: ]+' '{{print $2}}' | head -1"
    )).unwrap_or_else(|_| "—".into());

    // ZiVPN puerto
    let zivpn_port = sh(&format!(
        "grep '\"port\"' {ZIVPN_CFG} 2>/dev/null | grep -oE '[0-9]+' | head -1"
    )).unwrap_or_else(|_| "—".into());

    // UDP-GW puerto
    let udpgw_port = sh(
        "systemctl cat udpgw 2>/dev/null | grep -oE '\\-\\-listen-addr[^:]+:[0-9]+' | \
         grep -oE '[0-9]+$' | head -1 || echo '7300'"
    ).unwrap_or_else(|_| "7300".into());

    // BadVPN puerto
    let badvpn_port = sh(
        "systemctl cat badvpn 2>/dev/null | grep -oE '\\-\\-listen-addr[^:]+:[0-9]+' | \
         grep -oE '[0-9]+$' | head -1 || echo '7100'"
    ).unwrap_or_else(|_| "—".into());

    // DNSTT info
    let dnstt_info = sh(&format!(
        "grep -E '^(domain|ns|port)' {DNSTT_CFG} 2>/dev/null | head -3 | tr '\n' ' ' || echo 'No configurado'"
    )).unwrap_or_else(|_| "No configurado".into());

    // SSL/TLS dominio
    let ssl_domain = sh(&format!(
        "openssl x509 -in {SSL_CERT} -noout -subject 2>/dev/null | grep -oE 'CN=[^ ,]+' | cut -d= -f2 || \
         ls /etc/letsencrypt/live/ 2>/dev/null | head -1 || echo 'Sin SSL'"
    )).unwrap_or_else(|_| "Sin SSL".into());

    format!(
        "🌐 <b>Protocolos & Puertos</b>\n\
         ══════════════════════════\n\
         📡 <b>ACCESO REMOTO</b>\n\
         🔵 SSH:           :<code>{ssh_port}</code>\n\
         🔵 Dropbear:      :<code>{drop_port}</code>\n\
         ──────────────────────────\n\
         🌐 <b>PROXY & WEB</b>\n\
         🟢 Nginx:         :<code>{nginx_ports}</code>\n\
         🟠 HAProxy:       :<code>{haproxy_ports}</code>\n\
         ──────────────────────────\n\
         ⚡ <b>VPN & TÚNELES</b>\n\
         ⚡ XRay/V2Ray:    <code>{xray_ver}</code>\n\
         🦅 FalconProxy:   :<code>{falcon_port}</code>\n\
         🔐 ZiVPN:         :<code>{zivpn_port}</code>\n\
         ──────────────────────────\n\
         📶 <b>DNS & UDP</b>\n\
         🌐 UDP-GW:        :<code>{udpgw_port}</code>\n\
         📡 BadVPN:        :<code>{badvpn_port}</code>\n\
         📡 DNSTT:         <code>{dnstt_info}</code>\n\
         ──────────────────────────\n\
         🔒 SSL/TLS:       <code>{ssl_domain}</code>"
    )
}

fn traffic_monitor() -> String {
    let top_ips = sh(
        "ss -tn 2>/dev/null | awk 'NR>1 && /ESTAB/{print $5}' | \
         grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' | \
         sort | uniq -c | sort -rn | head -8 | \
         awk '{printf \"  %3d×  %s\\n\", $1, $2}'"
    ).unwrap_or_else(|_| "  Sin datos".into());

    let conn_sum = sh("ss -s 2>/dev/null | grep -E 'TCP:|UDP:' | head -4")
        .unwrap_or_else(|_| "N/A".into());

    let established = sh("ss -tn 2>/dev/null | grep -c ESTAB || echo 0")
        .unwrap_or_else(|_| "0".into());
    let time_wait   = sh("ss -tn 2>/dev/null | grep -c TIME-WAIT || echo 0")
        .unwrap_or_else(|_| "0".into());
    let close_wait  = sh("ss -tn 2>/dev/null | grep -c CLOSE-WAIT || echo 0")
        .unwrap_or_else(|_| "0".into());

    format!(
        "📈 <b>Monitor de Tráfico</b>\n\
         ══════════════════════════\n\
         🔌 Establecidas:  <code>{established}</code>\n\
         ⏳ TIME-WAIT:     <code>{time_wait}</code>\n\
         ⚠️  CLOSE-WAIT:   <code>{close_wait}</code>\n\
         ──────────────────────────\n\
         <b>Top IPs conectadas:</b>\n\
         <code>{top_ips}</code>\n\
         ──────────────────────────\n\
         <b>Resumen kernel:</b>\n\
         <code>{conn_sum}</code>"
    )
}

fn torrent_toggle() -> String {
    let blocked = sh(
        "iptables -L FORWARD -n 2>/dev/null | grep -c 'BitTorrent'"
    ).unwrap_or_else(|_| "0".into())
     .trim().parse::<u32>().unwrap_or(0) > 0;

    if blocked {
        sh("iptables -D FORWARD -m string --algo bm --string 'BitTorrent' -j DROP 2>/dev/null; \
            iptables -D FORWARD -m string --algo bm --string 'BitTorrent protocol' -j DROP 2>/dev/null; \
            iptables -D FORWARD -m string --algo bm --string 'peer_id=' -j DROP 2>/dev/null; \
            iptables -D FORWARD -m string --algo bm --string '.torrent' -j DROP 2>/dev/null; \
            iptables -D FORWARD -m string --algo bm --string 'info_hash' -j DROP 2>/dev/null; true").ok();
        "🟢 <b>Anti-P2P DESACTIVADO</b>\n══════════════════════════\nEl tráfico torrent/P2P ya no está bloqueado.".into()
    } else {
        sh("iptables -I FORWARD -m string --algo bm --string 'BitTorrent' -j DROP 2>/dev/null; \
            iptables -I FORWARD -m string --algo bm --string 'BitTorrent protocol' -j DROP 2>/dev/null; \
            iptables -I FORWARD -m string --algo bm --string 'peer_id=' -j DROP 2>/dev/null; \
            iptables -I FORWARD -m string --algo bm --string '.torrent' -j DROP 2>/dev/null; \
            iptables -I FORWARD -m string --algo bm --string 'info_hash' -j DROP 2>/dev/null; true").ok();
        "🚫 <b>Anti-P2P ACTIVADO</b>\n══════════════════════════\nTráfico torrent/P2P bloqueado en iptables.".into()
    }
}

// ──────────────────────────────────────────────────────────────
//  TECLADOS INLINE
// ──────────────────────────────────────────────────────────────

fn btn(label: &str, data: &str) -> InlineKeyboardButton {
    InlineKeyboardButton::callback(label.to_owned(), data.to_owned())
}

fn kb_main() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("👤 Usuarios",     "m:users"), btn("🌐 Protocolos",  "m:proto")],
        vec![btn("🖥 Recursos VPS", "m:vps"),   btn("🔧 Servicios",   "m:svc")],
    ])
}

fn kb_users() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("✨ Crear",      "u:create"), btn("🗑️ Eliminar",    "u:delete")],
        vec![btn("🔄 Renovar",   "u:renew"),  btn("✏️ Editar",       "u:edit")],
        vec![btn("🔒 Bloquear",  "u:lock"),   btn("🔓 Desbloquear",  "u:unlock")],
        vec![btn("📋 Listar",    "u:list"),   btn("🔍 Ver Info",     "u:view")],
        vec![btn("📱 Config",    "u:config"), btn("⏱️ Trial",        "u:trial")],
        vec![btn("👥 Masivo",    "u:bulk"),   btn("📊 Bandwidth",    "u:bw")],
        vec![btn("🏠 Inicio",    "m:main")],
    ])
}

fn kb_proto() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("🌐 Puertos & Protos", "p:info"),    btn("📈 Tráfico",    "p:traffic")],
        vec![btn("🚫 Anti-Torrent",     "p:torrent"), btn("🔄 Restart",    "p:restart")],
        vec![btn("🏠 Inicio", "m:main")],
    ])
}

fn kb_vps() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("🔃 Actualizar", "v:full"), btn("🏠 Inicio", "m:main")],
    ])
}

fn kb_svc() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("📋 Ver Estado",       "s:status"),  btn("🔃 Actualizar",     "s:status")],
        vec![btn("🔄 Nginx",            "s:nginx"),   btn("🔄 HAProxy",        "s:haproxy")],
        vec![btn("🔄 XRay/V2Ray",       "s:xray"),    btn("🔄 SSH",            "s:ssh")],
        vec![btn("🔄 FalconProxy",      "s:falcon"),  btn("🔄 ZiVPN",          "s:zivpn")],
        vec![btn("🔄 UDP-GW",           "s:udpgw"),   btn("🔄 BadVPN",         "s:badvpn")],
        vec![btn("🔄 Reiniciar TODO",   "s:all")],
        vec![btn("🏠 Inicio",           "m:main")],
    ])
}

fn kb_edit_choice() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![
        vec![btn("🔑 Cambiar Contraseña",  "ec:pass"),   btn("📅 Cambiar Expiración", "ec:days")],
        vec![btn("🔗 Límite Conexiones",   "ec:limit"),  btn("👁 Ver Info",           "ec:info")],
        vec![btn("🔒 Bloquear Ahora",      "ec:lock"),   btn("🔓 Desbloquear Ahora",  "ec:unlock")],
        vec![btn("❌ Cancelar",            "m:users")],
    ])
}

fn kb_back_users() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![
        btn("◀️ Usuarios", "m:users"),
        btn("🏠 Inicio",   "m:main"),
    ]])
}

fn kb_cancel() -> InlineKeyboardMarkup {
    InlineKeyboardMarkup::new(vec![vec![btn("❌ Cancelar", "m:users")]])
}

// ──────────────────────────────────────────────────────────────
//  HELPER: edita siempre el mismo mensaje (chat limpio)
// ──────────────────────────────────────────────────────────────

async fn show(bot: &Bot, chat_id: ChatId, db: &Db, text: &str, kb: InlineKeyboardMarkup) -> Res {
    let mut guard = db.lock().await;
    let sess = guard.entry(chat_id).or_default();

    if let Some(mid) = sess.screen_id {
        match bot
            .edit_message_text(chat_id, mid, text)
            .parse_mode(ParseMode::Html)
            .reply_markup(kb.clone())
            .await
        {
            Ok(_)  => return Ok(()),
            Err(_) => {} // fallback: crear nuevo
        }
    }

    let msg = bot
        .send_message(chat_id, text)
        .parse_mode(ParseMode::Html)
        .reply_markup(kb)
        .await?;
    sess.screen_id = Some(msg.id);
    Ok(())
}

// ──────────────────────────────────────────────────────────────
//  HELPERS DE NAVEGACIÓN
// ──────────────────────────────────────────────────────────────

async fn reset_session(db: &Db, chat_id: ChatId) {
    let mut g = db.lock().await;
    if let Some(s) = g.get_mut(&chat_id) {
        s.state     = State::Idle;
        s.tmp_user  = None;
        s.tmp_pass  = None;
        s.tmp_count = None;
    }
}

async fn set_state(db: &Db, chat_id: ChatId, state: State) {
    let mut g = db.lock().await;
    if let Some(s) = g.get_mut(&chat_id) { s.state = state; }
}

async fn go_main(bot: &Bot, chat_id: ChatId, db: &Db) -> Res {
    reset_session(db, chat_id).await;
    let welcome = welcome_screen();
    show(bot, chat_id, db, &welcome, kb_main()).await
}

async fn go_users(bot: &Bot, chat_id: ChatId, db: &Db) -> Res {
    reset_session(db, chat_id).await;
    show(bot, chat_id, db,
        "👤 <b>Gestión de Usuarios</b>\n══════════════════════════\nElige una acción:",
        kb_users()).await
}

// ──────────────────────────────────────────────────────────────
//  MANEJADOR DE CALLBACKS (botones inline)
// ──────────────────────────────────────────────────────────────

async fn on_callback(bot: Bot, q: CallbackQuery, db: Db) -> Res {
    bot.answer_callback_query(q.id.clone()).await.ok();

    let uid = q.from.id.0 as i64;
    if !is_admin(uid) { return Ok(()); }

    let data    = match q.data.as_deref() { Some(d) => d, None => return Ok(()) };
    let chat_id = match q.message.as_ref().map(|m| m.chat().id) { Some(c) => c, None => return Ok(()) };

    // ── Navegación principal ─────────────────────────────────
    match data {
        "m:main"  => return go_main(&bot, chat_id, &db).await,
        "m:users" => return go_users(&bot, chat_id, &db).await,
        "m:proto" => return show(&bot, chat_id, &db,
            "🌐 <b>VPN & Protocolos</b>\n══════════════════════════\nElige una acción:",
            kb_proto()).await,
        "m:vps"   => {
            let text = vps_full_stats();
            return show(&bot, chat_id, &db, &text, kb_vps()).await;
        }
        "m:svc"   => {
            let text = services_status();
            return show(&bot, chat_id, &db, &text, kb_svc()).await;
        }
        _ => {}
    }

    // ── Flujos de usuario que inician entrada de texto ───────
    let maybe_flow: Option<(State, &str)> = match data {
        "u:create" => Some((State::CreateUser1,
            "✨ <b>Crear Usuario</b>\n══════════════════════════\n📝 Nombre de usuario:")),
        "u:delete" => Some((State::DeleteUser,
            "🗑️ <b>Eliminar Usuario</b>\n══════════════════════════\n📝 Nombre de usuario a eliminar:")),
        "u:lock"   => Some((State::LockUser,
            "🔒 <b>Bloquear Usuario</b>\n══════════════════════════\n📝 Nombre de usuario a bloquear:")),
        "u:unlock" => Some((State::UnlockUser,
            "🔓 <b>Desbloquear Usuario</b>\n══════════════════════════\n📝 Nombre de usuario a desbloquear:")),
        "u:renew"  => Some((State::RenewUser1,
            "🔄 <b>Renovar Usuario</b>\n══════════════════════════\n📝 Nombre de usuario a renovar:")),
        "u:view"   => Some((State::ViewUser,
            "🔍 <b>Ver Información</b>\n══════════════════════════\n📝 Nombre de usuario:")),
        "u:config" => Some((State::ConfigUser,
            "📱 <b>Config Cliente</b>\n══════════════════════════\n📝 Nombre de usuario:")),
        "u:trial"  => Some((State::TrialUser,
            "⏱️ <b>Cuenta Trial</b>\n══════════════════════════\n📝 Nombre de usuario para el trial:")),
        "u:bw"     => Some((State::BandwidthUser,
            "📊 <b>Bandwidth de Usuario</b>\n══════════════════════════\n📝 Nombre de usuario:")),
        "u:edit"   => Some((State::EditUser1,
            "✏️ <b>Editar Usuario</b>\n══════════════════════════\n📝 Nombre de usuario a editar:")),
        "u:bulk"   => Some((State::BulkUser1,
            "👥 <b>Creación Masiva</b>\n══════════════════════════\n📝 Prefijo de usuarios (ej: <code>user</code>):")),
        _ => None,
    };

    if let Some((new_state, prompt)) = maybe_flow {
        {
            let mut g = db.lock().await;
            let s = g.entry(chat_id).or_default();
            s.state     = new_state;
            s.tmp_user  = None;
            s.tmp_pass  = None;
            s.tmp_count = None;
        }
        return show(&bot, chat_id, &db, prompt, kb_cancel()).await;
    }

    // ── Acciones instantáneas ────────────────────────────────
    match data {

        // ── Listar usuarios ──────────────────────────────────
        "u:list" => {
            let text = user_list();
            show(&bot, chat_id, &db, &text, kb_back_users()).await?;
        }

        // ── Sub-acciones de editar usuario ───────────────────
        "ec:pass" | "ec:days" | "ec:limit" | "ec:info" | "ec:lock" | "ec:unlock" => {
            let user = {
                let g = db.lock().await;
                g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default()
            };
            if user.is_empty() {
                return go_users(&bot, chat_id, &db).await;
            }
            match data {
                "ec:pass" => {
                    set_state(&db, chat_id, State::EditUserPass).await;
                    show(&bot, chat_id, &db,
                        &format!("✏️ <b>Cambiar Contraseña</b>\n══════════════════════════\nUsuario: <code>{user}</code>\n\n🔑 Nueva contraseña:"),
                        kb_cancel()).await?;
                }
                "ec:days" => {
                    set_state(&db, chat_id, State::EditUserDays).await;
                    show(&bot, chat_id, &db,
                        &format!("✏️ <b>Cambiar Expiración</b>\n══════════════════════════\nUsuario: <code>{user}</code>\n\n📅 Días de validez desde hoy:"),
                        kb_cancel()).await?;
                }
                "ec:limit" => {
                    let cur = db_get_limit(&user);
                    set_state(&db, chat_id, State::EditUserLimit).await;
                    show(&bot, chat_id, &db,
                        &format!("✏️ <b>Límite de Conexiones</b>\n══════════════════════════\nUsuario: <code>{user}</code>\nActual:  <code>{cur}</code>\n\n🔗 Nuevo límite (1–100):"),
                        kb_cancel()).await?;
                }
                "ec:info" => {
                    let info   = user_view(&user);
                    let prompt = format!("{info}\n\n✏️ <b>Editar <code>{user}</code> — ¿Qué deseas cambiar?</b>");
                    {
                        let mut g = db.lock().await;
                        if let Some(s) = g.get_mut(&chat_id) {
                            s.tmp_user = Some(user);
                            s.state    = State::EditUserChoice;
                        }
                    }
                    show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
                }
                "ec:lock" => {
                    let result = user_lock(&user);
                    let prompt = format!("{result}\n\n✏️ Editar <code>{user}</code> — ¿Qué más?");
                    {
                        let mut g = db.lock().await;
                        if let Some(s) = g.get_mut(&chat_id) {
                            s.tmp_user = Some(user);
                            s.state    = State::EditUserChoice;
                        }
                    }
                    show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
                }
                "ec:unlock" => {
                    let result = user_unlock(&user);
                    let prompt = format!("{result}\n\n✏️ Editar <code>{user}</code> — ¿Qué más?");
                    {
                        let mut g = db.lock().await;
                        if let Some(s) = g.get_mut(&chat_id) {
                            s.tmp_user = Some(user);
                            s.state    = State::EditUserChoice;
                        }
                    }
                    show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
                }
                _ => {}
            }
        }

        // ── Protocolos ───────────────────────────────────────
        "p:info" => {
            let text = proto_info();
            show(&bot, chat_id, &db, &text, kb_proto()).await?;
        }
        "p:traffic" => {
            let text = traffic_monitor();
            show(&bot, chat_id, &db, &text, kb_proto()).await?;
        }
        "p:torrent" => {
            let text = torrent_toggle();
            show(&bot, chat_id, &db, &text, kb_proto()).await?;
        }
        "p:restart" => {
            let mut out = String::from("🔄 <b>Restart de servicios</b>\n══════════════════════════\n");
            for svc in &["nginx", "haproxy", "xray", "v2ray", "falconproxy", "ssh"] {
                out.push_str(&format!("{}\n", service_restart(svc)));
            }
            show(&bot, chat_id, &db, &out, kb_proto()).await?;
        }

        // ── Recursos VPS ─────────────────────────────────────
        "v:full" => {
            let text = vps_full_stats();
            show(&bot, chat_id, &db, &text, kb_vps()).await?;
        }

        // ── Servicios ────────────────────────────────────────
        "s:status"  => {
            let text = services_status();
            show(&bot, chat_id, &db, &text, kb_svc()).await?;
        }
        "s:nginx"   => { let t = service_restart("nginx");        show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:haproxy" => { let t = service_restart("haproxy");      show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:ssh"     => { let t = service_restart("ssh");          show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:falcon"  => { let t = service_restart("falconproxy");  show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:zivpn"   => { let t = service_restart("zivpn");        show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:udpgw"   => { let t = service_restart("udpgw");        show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:badvpn"  => { let t = service_restart("badvpn");       show(&bot, chat_id, &db, &t, kb_svc()).await?; }
        "s:xray"    => {
            let r1 = service_restart("xray");
            let r2 = service_restart("v2ray");
            show(&bot, chat_id, &db, &format!("{r1}\n{r2}"), kb_svc()).await?;
        }
        "s:all" => {
            let svcs = ["nginx", "haproxy", "xray", "v2ray", "ssh", "dropbear",
                        "falconproxy", "zivpn", "udpgw", "badvpn"];
            let mut out = String::from("🔄 <b>Restart completo</b>\n══════════════════════════\n");
            for svc in &svcs {
                out.push_str(&format!("{}\n", service_restart(svc)));
            }
            show(&bot, chat_id, &db, &out, kb_svc()).await?;
        }

        _ => {}
    }

    Ok(())
}

// ──────────────────────────────────────────────────────────────
//  MANEJADOR DE MENSAJES DE TEXTO
// ──────────────────────────────────────────────────────────────

fn valid_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

async fn on_message(bot: Bot, msg: Message, db: Db) -> Res {
    // Borrar mensaje del usuario → chat limpio
    bot.delete_message(msg.chat.id, msg.id).await.ok();

    let uid = msg.from.as_ref().map(|u| u.id.0 as i64).unwrap_or(0);
    if !is_admin(uid) { return Ok(()); }

    let text    = msg.text().unwrap_or("").trim().to_string();
    let chat_id = msg.chat.id;

    if text == "/start" {
        reset_session(&db, chat_id).await;
        let welcome = welcome_screen();
        return show(&bot, chat_id, &db, &welcome, kb_main()).await;
    }

    if text == "/menu" {
        return go_main(&bot, chat_id, &db).await;
    }

    let state = {
        let g = db.lock().await;
        g.get(&chat_id).map(|s| s.state.clone()).unwrap_or_default()
    };

    match state {

        // ── Idle / esperando callback ─────────────────────────
        State::Idle | State::EditUserChoice => {}

        // ── Crear usuario — paso 1: username ─────────────────
        State::CreateUser1 => {
            if !valid_username(&text) {
                show(&bot, chat_id, &db,
                    "⚠️ Nombre inválido.\nSolo letras, números, <code>_</code> y <code>-</code>.\n\n📝 Usuario:",
                    kb_cancel()).await?;
                return Ok(());
            }
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_user = Some(text.clone());
                    s.state    = State::CreateUser2;
                }
            }
            show(&bot, chat_id, &db,
                &format!("✨ <b>Crear Usuario</b>\n══════════════════════════\n👤 <code>{text}</code>\n\n🔑 Contraseña:"),
                kb_cancel()).await?;
        }

        // ── Crear usuario — paso 2: password ─────────────────
        State::CreateUser2 => {
            if text.len() < 4 {
                show(&bot, chat_id, &db,
                    "⚠️ Contraseña muy corta (mínimo 4 caracteres).\n\n🔑 Contraseña:",
                    kb_cancel()).await?;
                return Ok(());
            }
            let user = {
                let mut g = db.lock().await;
                let u = g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default();
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_pass = Some(text.clone());
                    s.state    = State::CreateUser3;
                }
                u
            };
            show(&bot, chat_id, &db,
                &format!("✨ <b>Crear Usuario</b>\n══════════════════════════\n👤 <code>{user}</code>\n\n📅 Días de validez (ej: 30):"),
                kb_cancel()).await?;
        }

        // ── Crear usuario — paso 3: días ─────────────────────
        State::CreateUser3 => {
            let days: u32 = match text.parse() {
                Ok(d) if d > 0 && d <= 3650 => d,
                _ => {
                    show(&bot, chat_id, &db,
                        "⚠️ Número de días inválido (1–3650).\n\n📅 Días:",
                        kb_cancel()).await?;
                    return Ok(());
                }
            };
            let user = {
                let mut g = db.lock().await;
                let u = g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default();
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_count = Some(days);
                    s.state     = State::CreateUser4;
                }
                u
            };
            show(&bot, chat_id, &db,
                &format!("✨ <b>Crear Usuario</b>\n══════════════════════════\n👤 <code>{user}</code>  📅 {days} días\n\n🔗 Límite de conexiones simultáneas (ej: 2):"),
                kb_cancel()).await?;
        }

        // ── Crear usuario — paso 4: límite ───────────────────
        State::CreateUser4 => {
            let limit: u32 = match text.parse() {
                Ok(l) if l > 0 && l <= 100 => l,
                _ => {
                    show(&bot, chat_id, &db,
                        "⚠️ Límite inválido (1–100).\n\n🔗 Límite de conexiones:",
                        kb_cancel()).await?;
                    return Ok(());
                }
            };
            let (user, pass, days) = {
                let g = db.lock().await;
                let s = g.get(&chat_id);
                (
                    s.and_then(|x| x.tmp_user.clone()).unwrap_or_default(),
                    s.and_then(|x| x.tmp_pass.clone()).unwrap_or_default(),
                    s.and_then(|x| x.tmp_count).unwrap_or(30),
                )
            };
            let result = user_create(&user, &pass, days, limit);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Eliminar usuario ──────────────────────────────────
        State::DeleteUser => {
            let result = user_delete(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Bloquear ──────────────────────────────────────────
        State::LockUser => {
            let result = user_lock(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Desbloquear ───────────────────────────────────────
        State::UnlockUser => {
            let result = user_unlock(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Ver info ──────────────────────────────────────────
        State::ViewUser => {
            let result = user_view(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Config cliente ────────────────────────────────────
        State::ConfigUser => {
            let result = user_config(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Trial ─────────────────────────────────────────────
        State::TrialUser => {
            let result = user_trial(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Bandwidth ─────────────────────────────────────────
        State::BandwidthUser => {
            let result = user_bandwidth(&text);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Renovar — paso 1: username ────────────────────────
        State::RenewUser1 => {
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_user = Some(text.clone());
                    s.state    = State::RenewUser2;
                }
            }
            show(&bot, chat_id, &db,
                &format!("🔄 <b>Renovar Usuario</b>\n══════════════════════════\n👤 <code>{text}</code>\n\n📅 Días de validez desde hoy:"),
                kb_cancel()).await?;
        }

        // ── Renovar — paso 2: días ────────────────────────────
        State::RenewUser2 => {
            let days: u32 = match text.parse() {
                Ok(d) if d > 0 && d <= 3650 => d,
                _ => {
                    show(&bot, chat_id, &db, "⚠️ Días inválidos (1–3650).\n\n📅 Días:", kb_cancel()).await?;
                    return Ok(());
                }
            };
            let user = {
                let g = db.lock().await;
                g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default()
            };
            let result = user_renew(&user, days);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }

        // ── Editar — paso 1: username ─────────────────────────
        State::EditUser1 => {
            let info   = user_view(&text);
            let prompt = format!("{info}\n\n✏️ <b>Editar <code>{text}</code> — ¿Qué deseas cambiar?</b>");
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_user = Some(text);
                    s.state    = State::EditUserChoice;
                }
            }
            show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
        }

        // ── Editar — nueva contraseña ─────────────────────────
        State::EditUserPass => {
            if text.len() < 4 {
                show(&bot, chat_id, &db,
                    "⚠️ Contraseña muy corta (mínimo 4 caracteres).\n\n🔑 Nueva contraseña:",
                    kb_cancel()).await?;
                return Ok(());
            }
            let user = {
                let g = db.lock().await;
                g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default()
            };
            let result = user_change_pass(&user, &text);
            let prompt = format!("{result}\n\n✏️ Editar <code>{user}</code> — ¿Qué más?");
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) { s.state = State::EditUserChoice; }
            }
            show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
        }

        // ── Editar — nueva expiración ─────────────────────────
        State::EditUserDays => {
            let days: u32 = match text.parse() {
                Ok(d) if d > 0 && d <= 3650 => d,
                _ => {
                    show(&bot, chat_id, &db, "⚠️ Días inválidos (1–3650).\n\n📅 Días:", kb_cancel()).await?;
                    return Ok(());
                }
            };
            let user = {
                let g = db.lock().await;
                g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default()
            };
            let result = user_renew(&user, days);
            let prompt = format!("{result}\n\n✏️ Editar <code>{user}</code> — ¿Qué más?");
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) { s.state = State::EditUserChoice; }
            }
            show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
        }

        // ── Editar — nuevo límite de conexiones ───────────────
        State::EditUserLimit => {
            let limit: u32 = match text.parse() {
                Ok(l) if l > 0 && l <= 100 => l,
                _ => {
                    show(&bot, chat_id, &db, "⚠️ Límite inválido (1–100).\n\n🔗 Límite:", kb_cancel()).await?;
                    return Ok(());
                }
            };
            let user = {
                let g = db.lock().await;
                g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default()
            };
            let result = user_set_limit(&user, limit);
            let prompt = format!("{result}\n\n✏️ Editar <code>{user}</code> — ¿Qué más?");
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) { s.state = State::EditUserChoice; }
            }
            show(&bot, chat_id, &db, &prompt, kb_edit_choice()).await?;
        }

        // ── Bulk — paso 1: prefijo ────────────────────────────
        State::BulkUser1 => {
            if !valid_username(&text) {
                show(&bot, chat_id, &db, "⚠️ Prefijo inválido.\n\n📝 Prefijo:", kb_cancel()).await?;
                return Ok(());
            }
            {
                let mut g = db.lock().await;
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_user = Some(text.clone());
                    s.state    = State::BulkUser2;
                }
            }
            show(&bot, chat_id, &db,
                &format!("👥 <b>Creación Masiva</b>\n══════════════════════════\nPrefijo: <code>{text}</code>\n\n🔢 Cantidad (1–20):"),
                kb_cancel()).await?;
        }

        // ── Bulk — paso 2: cantidad ───────────────────────────
        State::BulkUser2 => {
            let count: u32 = match text.parse() {
                Ok(c) if c > 0 && c <= 20 => c,
                _ => {
                    show(&bot, chat_id, &db, "⚠️ Número inválido (1–20).\n\n🔢 Cantidad:", kb_cancel()).await?;
                    return Ok(());
                }
            };
            let prefix = {
                let mut g = db.lock().await;
                let p = g.get(&chat_id).and_then(|s| s.tmp_user.clone()).unwrap_or_default();
                if let Some(s) = g.get_mut(&chat_id) {
                    s.tmp_count = Some(count);
                    s.state     = State::BulkUser3;
                }
                p
            };
            show(&bot, chat_id, &db,
                &format!("👥 <b>Creación Masiva</b>\n══════════════════════════\nPrefijo: <code>{prefix}</code>\nCantidad: {count}\n\n📅 Días de validez:"),
                kb_cancel()).await?;
        }

        // ── Bulk — paso 3: días ───────────────────────────────
        State::BulkUser3 => {
            let days: u32 = match text.parse() {
                Ok(d) if d > 0 && d <= 3650 => d,
                _ => {
                    show(&bot, chat_id, &db, "⚠️ Días inválidos.\n\n📅 Días:", kb_cancel()).await?;
                    return Ok(());
                }
            };
            let (prefix, count) = {
                let g = db.lock().await;
                let s = g.get(&chat_id);
                (
                    s.and_then(|x| x.tmp_user.clone()).unwrap_or_default(),
                    s.and_then(|x| x.tmp_count).unwrap_or(1),
                )
            };
            let result = user_bulk(&prefix, count, days);
            reset_session(&db, chat_id).await;
            show(&bot, chat_id, &db, &result, kb_back_users()).await?;
        }
    }

    Ok(())
}

// ──────────────────────────────────────────────────────────────
//  MAIN
// ──────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    dotenv::dotenv().ok();
    pretty_env_logger::init();

    let token = std::env::var("TELEGRAM_BOT_TOKEN")
        .expect("❌ TELEGRAM_BOT_TOKEN no está configurado en .env");

    let bot: Bot = Bot::new(token);
    let db: Db   = Arc::new(Mutex::new(HashMap::new()));

    log::info!("🦅 FirewallFalcon Bot v2.0 — iniciado y listo");

    let handler = dptree::entry()
        .branch(
            Update::filter_callback_query().endpoint({
                let db = db.clone();
                move |bot: Bot, q: CallbackQuery| {
                    let db = db.clone();
                    async move { on_callback(bot, q, db).await }
                }
            }),
        )
        .branch(
            Update::filter_message().endpoint({
                let db = db.clone();
                move |bot: Bot, msg: Message| {
                    let db = db.clone();
                    async move { on_message(bot, msg, db).await }
                }
            }),
        );

    Dispatcher::builder(bot, handler)
        .enable_ctrlc_handler()
        .build()
        .dispatch()
        .await;
}
