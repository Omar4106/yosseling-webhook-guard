# Integración futura con Yosseling Studio

**Estado:** propuesta de arquitectura, no integración desplegada. Este repositorio es una demostración independiente. No contiene ni modifica código, credenciales, flujos o archivos de Yosseling ni n8n.

## Contrato mínimo

El receptor actual escucha exclusivamente en `127.0.0.1:8088`. `POST /webhooks` recibe un objeto con `id`, `type` y `payload`, firmado con `X-Webhook-Timestamp` (segundos Unix), `X-Webhook-Nonce` (aleatorio base64url de 22–64 caracteres) y `X-Webhook-Signature` (hex HMAC-SHA256 sobre `webhook-guard-v1\n<TIMESTAMP>\n<NONCE>\n<CUERPO EXACTO>`; LF real). Content-Type `application/json`. El secreto aleatorio se almacena sólo en el servidor local, nunca en navegador, frontend, URL, logs ni repositorio. La firma acredita al emisor que conoce el secreto; **no valida al usuario ni autoriza acciones**. No incluir PII, identificadores reales, mensajes personales ni credenciales en ejemplos o payload de demostración.

Respuesta: `202 accepted`, `200 duplicate`, `409 replayed_nonce` o `event_id_conflict`, `401` si la firma o ventana temporal falla, `413` si supera límite, `503` si la capacidad se agotó. Para reintento después de respuesta incierta, usar el mismo ID y cuerpo byte a byte, con timestamp/nonce y firma nuevos. El receptor actual protege replay e idempotencia en memoria por 15 minutos; no promete exactly-once ni persistencia a través de reinicios. No reintentar indefinidamente.

## Arquitectura propuesta, no activada

```mermaid
flowchart LR
  U[Usuario Yosseling] --> A[App servidor autenticado]
  A --> Q[Cola/RPC de tareas limitada y aislada]
  W[Worker local, conexión SALIENTE] --> Q
  W -->|JSON firmado| G[Webhook Guard loopback]
  G -->|Recibo, no ejecución| W
  W -. fase futura, aprobación y claim durable .-> N[n8n privado, acciones permitidas]
```

1. App autentica sesión en servidor y comprueba permisos por usuario y rol; nunca confía en UID/rol aportado desde el navegador. Cada usuario accede exclusivamente a sus propias tareas y plantillas.
2. Cola/RPC con políticas de aislamiento por usuario, máquina local con identidad independiente y permisos mínimos. No clave administrativa de toda la base ni credenciales privadas de Gmail/WhatsApp/Calendar. Validar y revalidar rol y autorización antes de reclamar una tarea.
3. Worker local reclama una tarea por conexión **saliente** autenticada, con límites y nonce/idempotencia propios. Construye el cuerpo canónico, HMAC fresco y llama a loopback. No exponer n8n, WAHA, Webhook Guard ni otras APIs privadas a internet o a un túnel público. Un servicio alojado no puede acceder al localhost del portátil por sí solo.
4. Webhook Guard actual responde sólo con recibo. Una futura capa separada, durable, con reclamo transaccional y catálogo fijo de acciones de bajo riesgo, podría coordinar n8n. No pasar payload directamente a Execute Workflow, shell, código, URLs arbitrarias, credenciales o herramientas. Validar esquema por tipo y usuario de nuevo; supervisar errores con métricas agregadas.
5. Para una operación externa o irreversible, presentar acción/destinatario/contenido exactos y obtener confirmación explícita de quien está autorizado, con token de un uso, vencimiento y binding a intención. No enviar nada automáticamente a terceros ni reutilizar credenciales del propietario para invitados.

## Antes de una implementación real

- Estado durable de nonce, reclamos y resultados con expiración, transacciones y prueba de concurrencia entre procesos/reinicios.
- Separación de identidad de sesión y transportes, secretos rotables y autenticación de máquina; TLS donde corresponda, protección contra CSRF/SSRF y abuso, rate limits y cuotas por usuario.
- QA con dos identidades sintéticas, autorización negada por defecto, datos ficticios, no acciones reales. Revisar fallos y códigos con logs sin payload ni firmas.
- Validar primero en entorno aislado, aprobar cambios y respaldos antes de tocar el sistema existente. Mantener rollback y desactivar el puente si alguna guardia falla.

**Este proyecto no implementa esa cola, worker, conexión n8n, permisos multiusuario ni envío externo.** Su finalidad actual es demostrar cómo autenticar y recibir solicitudes locales de forma robusta sin procesar sus contenidos.
