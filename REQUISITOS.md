# Requisitos

Cada usuario instala y configura estos componentes en su equipo. No se incluyen en el repositorio.

## MCP

Se usan los MCP que traen los Powers instalados en Kiro. SOC Workforce no copia su configuración ni sus credenciales.

| Power | MCP | Para qué se usa | Obligatorio / recomendado |
|---|---|---|---|
| threat-intelligence | gti-agentic, robin | Reputación y contexto de IOC (GTI / VirusTotal), CTI | Obligatorio |
| exposure-hunting | falcon-mcp, cisco-secure-access, panos, cisco-email | Exposición interna: detecciones, DNS, firewall, correo | Recomendado |
| static-analysis | remnux, remnux-docs | Análisis estático de archivos (N2) | Recomendado |
| reverse-engineering | ghidra, radare2 | Ingeniería inversa (N2) | Recomendado |
| dynamic-analysis | x64dbg | Análisis dinámico en entorno remoto aislado, solo con autorización | Opcional |

Variables y credenciales: las define cada Power en su propio `mcp.json`. Consulta el README de cada Power.

## Herramientas

| Herramienta | Versión mínima | Notas |
|---|---|---|
| Python | 3.14 | Con `venv` |
| Kiro CLI | 3.10.0 | Sesión iniciada con `kiro-cli login` (no hace falta API key) |
| Kiro IDE | actual | Interfaz de investigación |

## Credenciales

SOC Workforce no tiene credenciales propias. No se suben a git.
