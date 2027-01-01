"""Generate an offline dashboard. Only escaped text and fixed scripts enter HTML."""
from base64 import b64encode
from hashlib import sha256
from html import escape
from pathlib import Path

ROOT = Path(__file__).parent
WINDOWS = {1: "24 h", 7: "7 días", 30: "30 días"}
NAMES = {"UP": "Operativo", "DOWN": "Caído", "DEGRADED": "Degradado",
         "UNKNOWN": "Sin datos", "PASS": "Correcto", "FAIL": "Fallando",
         "INCONCLUSIVE": "Sin confirmar", "OPEN": "En incidencia"}
COLORS = dict(UP="ok", PASS="ok", DOWN="bad", FAIL="bad", OPEN="bad",
              DEGRADED="warn", UNKNOWN="off", INCONCLUSIVE="warn")


def badge(code, name="", *, title=True):
    color = COLORS[code]
    icon = {"ok":"✓", "bad":"×", "warn":"!", "off":"–"}[color]
    hint = f' title="{code}"' if title else ""
    return (f'<span class="pill {color}"{hint}><i>{icon}</i>'
            f'{name or NAMES[code]}</span>')


def metrics(db, alias, proto, now, days, stamp, threshold):
    """Produce 72 equally spaced buckets. Omit gaps from the denominator."""
    step = days * 1200
    start = now - 72 * step
    points = [None] * 72
    strip, total, good, average, measured = [], 0, 0, 0, 0
    counts = dict(ok=0, warn=0, bad=0)
    rows = db.execute("""SELECT (ts-?)/?,count(*),sum(good),avg(ms),count(ms),
         max(incident OR policy_open),max(policy='FAIL'),max(policy='INCONCLUSIVE'),max(ms>?)
         FROM samples WHERE target=? AND proto=? AND ts>? AND ts<=? GROUP BY 1""",
         (start+1, step, threshold, alias, proto, start, now))
    for ix, n, valid, ms, count, opened, fail, uncertain, slow in rows:
        total += 2*n
        good += valid
        if ms is not None:
            average += ms*count
            measured += count
            points[ix] = ms
        color = "bad" if opened else "warn" if slow or fail or uncertain or valid < 2*n else "ok"
        counts[color] += 1
        strip.append(f'<rect class="{color}" x="{ix*6}" width="6" height="8">'
                     f'<title>{stamp(start+ix*step)} · {valid}/{2*n} DNS</title></rect>')
    peak = max([x for x in points if x is not None] or [1])
    top = max(1, int(peak*1.25)+1)
    svg = []
    for i in range(5):
        y = 10 + 24*i
        svg.append(f'<path class="grid" d="M43 {y}H475"/><text x="38" y="{y+4}" '
                   f'text-anchor="end">{top*(4-i)/4:g}</text>')
    line = []
    for i, ms in enumerate(points + [None]):
        if ms is not None:
            line.append((46+6*i, round(106-96*ms/top, 2)))
        elif line:
            path = "M" + " L".join(f"{x} {y}" for x,y in line)
            svg.append(f'<path class="area" d="{path}V106H{line[0][0]}Z"/>'
                       f'<path class="curve" d="{path}"/>')
            if len(line) == 1:
                svg.append(f'<circle cx="{line[0][0]}" cy="{line[0][1]}" r="3"/>')
            line = []
    for i in range(5):
        when = stamp(start+step*18*i)
        label = when[11:16] if days == 1 else when[5:10]
        svg.append(f'<text x="{43+108*i}" y="126" text-anchor="middle">{label}</text>')
    pct = f"{100*good/total:.2f}%" if total else "—"
    latency = f"{average/measured:.2f}".replace(".", ",")+" ms" if measured else "—"
    summary = (f"Correctos {counts['ok']} · {counts['warn']} con avisos · "
               f"{counts['bad']} con incidencias · {72-len(strip)} sin muestras")
    return f"""<section data-days="{days}" aria-label="{WINDOWS[days]}">
    <div class="kpi"><div>Disponibilidad observada<b title="{pct}">{pct.replace('.', ',')}</b></div>
    <div>Latencia media<b>{latency}</b></div></div>
    <small>{proto} · {good}/{total} consultas válidas · {WINDOWS[days]} · Pares con latencia · {measured}</small>
    <svg viewBox="0 0 500 135" role="img" aria-label="Latencia media {latency} en {WINDOWS[days]}">
    {''.join(svg)}</svg><svg class="strip" viewBox="0 0 432 8" role="img"
    aria-label="Cronología de incidencias {proto}">{''.join(strip)}</svg>
    <small>Intervalos · {summary}</small></section>"""


def events(db, alias, name, stamp, threshold):
    # Traverse backwards so an opening can be paired with its next recovery.
    result = []
    for proto in ("UDP","TCP"):
        # Latency warnings are derived from measured pairs, independent of DNS incidents.
        if threshold is not None:
            slow = db.execute("""SELECT ts,ms FROM samples WHERE target=? AND proto=? AND ms>?
                                 ORDER BY ts DESC,id DESC LIMIT 20""", (alias,proto,threshold))
            last_close = None
            for ts, ms in slow:
                if last_close and ts >= last_close:
                    continue
                previous = db.execute("""SELECT max(ts) FROM samples WHERE target=? AND proto=?
                                         AND ts<? AND ms<=?""", (alias,proto,ts,threshold)).fetchone()[0]
                start = db.execute("""SELECT min(ts) FROM samples WHERE target=? AND proto=?
                                      AND ts>? AND ms>?""", (alias,proto,previous or 0,threshold)).fetchone()[0]
                end = db.execute("""SELECT min(ts) FROM samples WHERE target=? AND proto=?
                                    AND ts>? AND ms<=?""",(alias,proto,ts,threshold)).fetchone()[0]
                last_close = start
                result.append((start, f'<tr><td>{stamp(start)}</td><td>{name} · {proto}</td>'
                    f'<td>Latencia elevada<small>{ms:.2f} ms · límite {threshold} ms</small></td>'
                    f'<td><span class="pill {"ok" if end else "warn"}">{"Resuelta" if end else "Aviso"}</span>'
                    f'<small>{stamp(end) if end else ""}</small></td></tr>'))
        closed = {}
        for ts, cause, dns, policy in db.execute("""SELECT ts,cause,event,policy_event FROM samples
                WHERE target=? AND proto=? AND (event!='' OR policy_event!='')
                ORDER BY ts DESC,id DESC LIMIT 200""", (alias,proto)):
            for kind, event in (("Servicio DNS", dns), ("Filtrado incorrecto", policy)):
                if event == "RECOVERED":
                    closed[kind] = ts
                if event != "INCIDENT":
                    continue
                end = closed.pop(kind, None)
                label = "Resuelta" if end else "Activa"
                result.append((ts, f'<tr><td>{stamp(ts)}</td><td>{name} · {proto}</td>'
                    f'<td>{kind}<small>{escape(cause)}</small></td>'
                    f'<td><span class="pill {"ok" if end else "bad"}">{label}</span>'
                    f'<small>{stamp(end) if end else ""}</small></td></tr>'))
    return result


def guidance(row, status):
    if status == "UNKNOWN":
        return "Faltan datos recientes. Comprueba el monitor, el reloj y el presupuesto de consultas."
    if row[1] < 2:
        if "SERVFAIL" in row[3]:
            return "El resolver devolvió SERVFAIL. Revisa el registro y sus servidores de reenvío."
        if "INVALID" in row[3] or "TRUNCATED" in row[3]:
            return "Respuesta incompleta o inválida. Compara UDP con TCP y consulta el registro del servidor."
        return "Revisa la conectividad al resolver y el puerto configurado. Compara ambos protocolos."
    if row[2] == "FAIL":
        return ("Revisa el dominio permitido y el bloqueado en el registro de consultas. "
                "Comprueba las listas, el grupo del cliente y el modo de bloqueo esperado.")
    if row[2] == "INCONCLUSIVE":
        return "Confirma que el dominio existe y que el modo de bloqueo del perfil coincide con el servidor."
    if row[6] or row[9]:
        return "Recuperación pendiente. Se requieren dos pruebas correctas consecutivas."
    return "La última prueba coincide con el perfil. El registro del servidor permite verificar el motivo."


def table(rows):
    if not rows:
        return '<p>Sin incidencias confirmadas en el historial disponible.</p>'
    return ('<div class="scroll"><table><thead><tr><th>Inicio UTC</th><th>Servidor</th>'
            '<th>Incidencia</th><th>Estado y cierre UTC</th></tr></thead><tbody>'
            + "".join(html for _,html in rows) + "</tbody></table></div>")


def render(db, cfg, now, mode, latest, state, stamp, admin_link, heartbeat, digest):
    cards, alerts, history, incidents, times = [], [], [], [], []
    for i, target in enumerate(cfg["targets"], 1):
        alias = f"DNS-{i}"
        name = escape(target.get("alias",alias))
        threshold = target.get("latency_ms")
        incidents.extend(events(db,alias,name,stamp,threshold))
        protocols, details, charts, statuses, policies = [], [], [], [], []
        for proto in ("UDP","TCP"):
            row = latest(db,alias,proto)
            status = state(row,now,cfg[proto.lower()])
            policy = "INCONCLUSIVE" if status == "UNKNOWN" else "OPEN" if row[9] else row[2]
            statuses.append(status)
            policies.append(policy)
            protocols.append(badge(status,proto))
            cause = escape(row[3]) if row else "—"
            ts = stamp(row[0]) if row else "—"
            if row:
                times.append(row[0])
            success = db.execute("SELECT max(ts) FROM samples WHERE target=? AND proto=? AND good=2",
                                 (alias,proto)).fetchone()[0]
            details.append(f'<h3>{proto} · {NAMES[status]} · {NAMES[policy]} ({policy})</h3>'
                           f'<small>{ts} · Permitido / bloqueado · {cause}</small>'
                           f'<p>{guidance(row,status)}</p><small>Último éxito DNS · {stamp(success)}</small>')
            if (threshold and status != "UNKNOWN" and row[4] is not None and row[4] > threshold):
                alerts.append((2, f'<aside><b>⚠ {name} · Latencia elevada</b>'
                    f'<small>{proto} · {row[4]:.2f} ms · límite {threshold} ms</small>'
                    f'<button data-diagnose="d{i}">Ver diagnóstico</button></aside>'))
                details.append('<p>Compara la latencia con las últimas 24 horas, revisa la carga del servidor '
                               'y comprueba si el retraso afecta también al otro protocolo.</p>')
            if status != "UP" or policy != "PASS":
                confirmed = bool(row and (row[6] or row[9]))
                reason = "faltan datos recientes" if status == "UNKNOWN" else (
                    "el servicio DNS requiere atención" if status != "UP" else
                    "el filtrado no está confirmado" if policy == "INCONCLUSIVE" else
                    "el DNS responde, pero hay una incidencia de filtrado" if policy == "OPEN" else
                    "el DNS responde, pero el filtrado no coincide")
                streak = (row[5] if status != "UP" else row[8]) if row else 0
                count = f" · {-streak} fallos consecutivos" if streak < 0 and status != "UNKNOWN" else ""
                mark = "Policy incident" if row and row[9] else "DNS"
                alerts.append((0 if confirmed else 1, f'<aside title="{mark}"><b>⚠ {name} · {reason}</b>'
                    f'<small>{proto} · {ts}{count}</small><button data-diagnose="d{i}">Ver diagnóstico</button></aside>'))
            charts.append(f'<div data-proto="{proto}">' + ''.join(
                metrics(db,alias,proto,now,d,stamp,threshold) for d in WINDOWS) + '</div>')
            history.append(f'<article><h2>{name} · {proto}</h2><p>{ts} · {cause}</p>'
                           f'<small>Último éxito DNS · {stamp(success)}</small>'
                           + charts[-1].replace('data-proto=', 'data-history=') + '</article>')
        dns = statuses[0] if statuses[0] == statuses[1] else "DEGRADED"
        filtering = next(k for k in ("OPEN","FAIL","INCONCLUSIVE","PASS") if k in policies)
        link = admin_link(target)
        if mode == "demo":
            caption = "Abrir Pi-hole" if i == 1 else "Abrir panel"
            link = f'<button data-example="example{i}">{caption} ↗</button>'
            details.append(f'<p id="example{i}" hidden>En el monitor real, configura admin_url para abrir '
                           'tu servidor. La demo no conecta con ningún equipo.</p>')
        cards.append(f"""<article><div class="line"><h2><span class="server">▤</span> {name}</h2>{link}</div>
        <div class="line rule">Servicio DNS {badge(dns)}</div><div class="line rule">Filtrado {badge(filtering, title=False)}</div>
        {''.join(charts)}<div class="line foot"><button data-diagnose="d{i}">Diagnóstico →</button>
        <div>{''.join(protocols)}</div></div><details id="d{i}"><summary>Detalle por protocolo</summary>
        {''.join(details)}</details></article>""")
    incidents.sort(key=lambda x:x[0], reverse=True)
    alert_html = "".join(x[1] for x in sorted(alerts,key=lambda x:x[0]))
    privacy = ("Demostración sin conexión · Valores simulados" if mode == "demo" else
               "Vista privada · Los enlaces incluyen la dirección del servidor" if any(
                   "admin_url" in t for t in cfg["targets"]) else "Vista privada · Datos locales")
    label = {"live":"Actividad sin verificar","stopped":"Monitor detenido","snapshot":"Prueba puntual",
             "demo":"Datos de ejemplo"}[mode]
    controls = (ROOT/"panel.js").read_text(encoding="utf-8")
    css = (ROOT/"panel.css").read_text(encoding="utf-8")
    ui_hash = b64encode(sha256(controls.encode()).digest()).decode()
    script = f"<script>{heartbeat}</script>" if mode=="live" else ""
    latest_ts = max(times, default=0)
    return f"""<!doctype html><html lang="es"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; script-src 'sha256-{digest}' 'sha256-{ui_hash}'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>DNSLab · Estado de la red</title><style>{css}</style><body>
<header><div class="wrap"><strong><svg viewBox="0 0 40 40" aria-hidden="true"><path d="M30 7L8 30L33 32"/>
<circle cx="30" cy="7" r="5"/><circle cx="8" cy="30" r="5"/><circle cx="33" cy="32" r="5"/></svg>DNSLab</strong>
<nav aria-label="Secciones"><button data-view="home">Resumen</button><button data-view="events">Incidencias</button>
<button data-view="history">Historial</button></nav>
<span id="health" role="status" data-ts="{now}" data-mode="{mode}">{label}</span>
<button id="theme" aria-label="Cambiar tema">◐ Tema</button></div></header>
<main class="wrap"><p class="privacy">{privacy} · Generado {stamp(now)} UTC</p>
<div class="line intro"><div><h1 id="title" tabindex="-1">Estado de la red</h1>
<small id="age" data-last="{latest_ts}">Última prueba · {stamp(latest_ts)} UTC</small></div>
<div class="filters"><div id="protocol" role="group" aria-label="Protocolo de la gráfica"><button data-p="UDP">UDP</button><button data-p="TCP">TCP</button></div>
<div id="range" role="group" aria-label="Periodo de la gráfica">{''.join(f'<button data-days-choice="{d}">{label}</button>' for d,label in WINDOWS.items())}</div></div></div>
<noscript>Vista estática. Se muestran todos los periodos y protocolos. Comprueba la fecha de la muestra.</noscript>
<section data-page="home">{alert_html}<div class="cards">{''.join(cards)}</div>
<article><div class="line"><h2>Incidencias recientes</h2><button data-view="events">Ver todas →</button></div>
{table(incidents[:4])}</article></section>
<section data-page="events"><article><h2>Incidencias y avisos</h2>
<p>Hasta 200 cambios recientes por servidor y protocolo. Se muestran las aperturas disponibles, sus cierres y avisos de las últimas 20 muestras lentas por protocolo.</p>
{table(incidents)}</article></section>
<section data-page="history"><div class="cards">{''.join(history)}</div></section>
<footer>Disponibilidad = respuestas NOERROR o NXDOMAIN / consultas observadas. Latencia media por par de pruebas.
La franja marca periodos correctos en verde, avisos en ámbar e incidencias en rojo. Gris indica ausencia de muestras.
Las horas se muestran en UTC. Los estados de las tarjetas reflejan la última observación de ambos protocolos.</footer>
</main>{script}<script type="text/javascript">{controls}</script></body></html>"""
