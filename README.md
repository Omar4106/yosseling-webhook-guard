# Webhook Guard | Yosseling Studio

**Receptor local de webhooks autenticados, escrito en Go.** Un proyecto de portafolio de ingeniería backend que demuestra validación de API, criptografía de mensajes, concurrencia, idempotencia, observabilidad y pruebas sin dependencias externas.

No ejecuta ni reenvía eventos. Recibe un JSON, verifica su firma, registra temporalmente un identificador y el hash del cuerpo, y responde con una confirmación. No almacena el cuerpo ni imprime credenciales, cabeceras, identificadores o datos del evento.

## Arquitectura

```mermaid
flowchart LR
  C[Cliente local] -->|JSON + HMAC + timestamp + nonce| H[HTTP 127.0.0.1]
  H --> V[Validación de tamaño y esquema]
  V --> S[HMAC constante + ventana temporal]
  S --> M[Registro en memoria con mutex]
  M --> R[Recibo 202 / duplicado 200 / rechazo]
  R --> O[Métricas y logs sin datos]
```

- **HTTP:** enlace fijo a loopback IPv4, timeout de lectura/escritura de 5 s, cabeceras limitadas.
- **Autenticación:** HMAC-SHA256 sobre bytes exactos; comparación constante; timestamp con ventana de 5 min al pasado y 30 s al futuro.
- **Anti-replay:** nonce único por 15 min. Reclamo atómico bajo mutex. 32 solicitudes concurrentes con el mismo nonce sólo aceptan una.
- **Idempotencia:** ID de evento + hash del cuerpo exacto, 15 min. Nuevo nonce con mismo ID y mismo cuerpo devuelve `duplicate`; mismo ID y cuerpo diferente devuelve conflicto. La serialización JSON debe mantenerse byte por byte.
- **Límites:** 64 KiB de cuerpo, 10,000 nonces y 10,000 eventos vivos; a capacidad máxima se rechaza (503) sin expulsar registros vigentes.
- **Privacidad:** payload opaco, sin ejecución, contactos, reenvío, archivos, comandos ni servicios externos. Métricas agregadas; logs de estado, resultado y duración.

## Ejecutar localmente

Requiere Go 1.23+ (probado con Go 1.27.5). Compila y ejecuta:

```bash
go test -race -cover ./...
go vet ./...
go build -o ./bin/webhook-guard ./cmd/webhook-guard
```

Genera 32 bytes criptográficos en la sesión de shell. No uses estas variables en Git, logs, ni compartas tu secreto.

```bash
export WEBHOOK_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export WEBHOOK_PORT=8088
./bin/webhook-guard
```

En Windows PowerShell:

```powershell
go build -o .\bin\webhook-guard.exe .\cmd\webhook-guard
```

```powershell
$bytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
$env:WEBHOOK_SECRET = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
$env:WEBHOOK_PORT = '8088'
.\bin\webhook-guard.exe
```

El servicio queda escuchando sólo en `127.0.0.1:8088`. Para la prueba usa otra terminal con el mismo valor del secreto establecido de forma privada. El secreto debe ser base64url sin relleno, de 32–64 bytes decodificados. Nunca publicar ese puerto con túneles.

## Contrato HTTP

| Método/ruta | Qué hace |
|---|---|
| GET /health | `{"ok":true,"code":"healthy"}` |
| GET /metrics | contadores acumulados sin datos individuales |
| POST /webhooks | valida un evento y registra un recibo temporal |

Ejemplo ficticio:

```json
{"id":"demo-001","type":"demo.created","payload":{"label":"fictional"}}
```

Campos obligatorios `id`, `type` (1–128 caracteres ASCII seguros) y `payload` (objeto JSON). No se permiten claves de primer nivel adicionales o duplicadas. El payload interno permanece opaco y no se interpreta.

Cabeceras: `Content-Type: application/json`, `X-Webhook-Timestamp` (Unix segundos decimales), `X-Webhook-Nonce` (base64url, 22–64 caracteres), `X-Webhook-Signature` (64 hex minúsculas). Se firma UTF-8:

```text
webhook-guard-v1\n<TIMESTAMP>\n<NONCE>\n<CUERPO EXACTO>
```

`\n` representa un salto de línea LF real. No se añade LF después del cuerpo por defecto.

Prueba mediante curl y Python 3 (cliente de ejemplo) o con PowerShell:

```bash
curl -s http://127.0.0.1:8088/health
bash examples/send-demo.sh
bash examples/send-demo.sh
curl -s http://127.0.0.1:8088/metrics
```

```powershell
Invoke-RestMethod http://127.0.0.1:8088/health
.\examples\send-demo.ps1
.\examples\send-demo.ps1
Invoke-RestMethod http://127.0.0.1:8088/metrics
```

La primera solicitud devuelve `202 accepted`; la segunda (mismo cuerpo/ID, nonce fresco) `200 duplicate`. Ejemplo de rechazo: POST sin firma devuelve 401. El servidor nunca devuelve ni repite el cuerpo del evento.

| Código HTTP | Resultado |
|---|---|
| 202 | accepted |
| 200 | duplicate; healthy |
| 400 | invalid_event, invalid_body, query_not_allowed |
| 401 | invalid_authentication, timestamp_outside_window |
| 404 / 405 | not_found / method_not_allowed |
| 409 | replayed_nonce, event_id_conflict |
| 413 / 415 | body_too_large / unsupported_media_type |
| 503 | capacity_exhausted |

## Pruebas y calidad

```bash
go test -race -cover ./...
go vet ./...
go test -v ./internal/guard
```

Los tests con httptest incluyen autenticación inválida, manipulación, replay y deduplicación concurrentes, expiración, cuerpos excesivos (incluido streaming), JSON mal formado, encabezados duplicados, capacidad, métricas, privacidad de logs y configuración inválida. CI de GitHub Actions ejecuta formato, vet, race/coverage y build; CI remota no ejecutada hasta publicar el repositorio. Pruebas locales: 21 tests principales, incluido race detector y 9 casos negativos de JSON; cobertura 95.2% del paquete guard en Go 1.27.5. Smoke de binario Linux con curl y Windows amd64 con PowerShell: health 200, recibo 202, duplicado 200 y métricas coherentes.

## Alcance y límites

Demostración local, no servicio de producción. El estado reside **sólo en memoria** y se pierde al reiniciar, por tanto anti-replay/idempotencia no persisten entre procesos, reinicios ni réplicas. No hay entrega externa, garantía exactly-once, persistencia, API pública, TLS, autenticación multiusuario, rotación de secretos o rate limit por origen. HTTP sólo en loopback; cualquier proceso local con el secreto puede firmar. No implementar túneles. Si se escalara, se requerirían TLS, gestión de secretos, almacenamiento transaccional durable para reclamos, rate limits, límites de conexiones y trazabilidad de amenazas. La verificación de firma no implica confianza en el contenido.

Proyecto independiente de portafolio de Yosseling Studio, creado con asistencia de IA para diseño, código y pruebas; el autor debe entender y revisar la implementación antes de presentarla o adaptarla. Datos de ejemplo completamente ficticios. Licencia MIT.

## English summary

Webhook Guard is a local-only Go HTTP receiver for signed JSON events. It uses HMAC-SHA256, timestamp validation, a bounded in-memory nonce/event ledger with atomic replay and idempotency checks, privacy-safe logs and counters, request-size limits, and race-tested concurrent behavior. It deliberately does not execute payloads, send requests, or persist event bodies. This is an AI-assisted engineering portfolio demonstrator, not a production-ready or distributed webhook service. See the Spanish setup and security boundaries above.


## Integración futura con Yosseling

Consulta [el contrato y límites propuestos](docs/integracion-yosseling.md). Este proyecto es independiente: no está conectado a la aplicación ni a sus flujos n8n actuales y no debe abrir puertos.
