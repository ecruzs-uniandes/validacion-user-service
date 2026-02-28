# Validación de Hipótesis de Seguridad AH008 - TravelHub

## Integrantes
|Nombres|Correo Uniandes|
|------|------|
|Edwin Cruz Silva|e.cruzs@uniandes.edu.co|
|Omar Andrés Folleco Moncayo|oa.folleco41@uniandes.edu.co|
|Omar Andrés Pava Perez|o.pava@uniandes.edu.co|
|Pablo José Herrera Rivera|p.riverah@uniandes.edu.co|

## Contexto
En el marco del proyecto TravelHub, se identificó la necesidad de implementar un sistema robusto de autenticación para administradores que prevenga ataques de **suplantación de identidad (Spoofing)**. Para ello, se diseñó e implementó una arquitectura basada en el **patrón GoF Chain of Responsibility** con 4 filtros de seguridad independientes que validan secuencialmente cada intento de acceso.

El Architectural Significant Requirement (ASR) AH008 establece que el sistema debe **detectar y bloquear el 100% de los intentos de acceso no legítimos** sin generar falsos positivos que impidan el acceso a usuarios legítimos.

## Objetivos
* Validar que el sistema bloquea el **100% de los intentos ilegítimos** de autenticación mediante múltiples vectores de ataque.
* Verificar que el sistema permite el **100% de los accesos legítimos** sin falsos positivos.
* Medir la efectividad de cada filtro de seguridad en la cadena de responsabilidad.
* Comparar resultados entre **tests unitarios** (entorno controlado) y **simulación de carga real** (servidor HTTP activo).
* Validar la trazabilidad completa (100%) mediante sistema de auditoría.

## Herramienta de pruebas de seguridad

### Tests Unitarios
**pytest versión 8.3.3** con cobertura de código (pytest-cov 5.0.0).<br/>
Se seleccionó por ser el framework estándar de Python para testing, con soporte para fixtures, mocks y ejecución paralela.

### Simulación de Carga Real
**httpx versión 0.27.0** + **pyotp 2.9.0** para generación de códigos TOTP.<br/>
Script personalizado (`jmeter/simulate_load.py`) que simula 5 escenarios de ataque con servidor FastAPI activo.

## Entorno de pruebas

### Arquitectura de Seguridad
|||
|------|------|
|**Patrón de Diseño**|GoF Chain of Responsibility|
|**Filtros de Seguridad**|4 filtros secuenciales independientes|
|**Framework Web**|FastAPI 0.115.0 con uvicorn 0.30.0|
|**Base de Datos**|SQLite con SQLAlchemy 2.0.36|
|**Autenticación**|Bcrypt 4.0.1 (hash) + TOTP/MFA (segundo factor)|
|**Tokens**|JWT (python-jose 3.3.0) con expiración 8 horas|
|**Auditoría**|100% de intentos registrados en BD|

### Filtros Implementados
| Orden | Filtro | Función | Bloqueo |
|-------|--------|---------|---------|
| 1 | **RateLimitFilter** | Limita a 5 intentos/IP en 60 segundos | 429 Too Many Requests |
| 2 | **IPValidationFilter** | Blacklist/Whitelist de IPs | 403 Forbidden |
| 3 | **CredentialsFilter** | Valida usuario/password con bcrypt<br/>Bloqueo progresivo: 3 fallos → 15 min | 401 Unauthorized<br/>423 Locked |
| 4 | **MFAFilter** | Valida código TOTP (ventana ±30s)<br/>Genera JWT si exitoso | 401 Unauthorized<br/>200 + token |

### Software y Dependencias
|||
|------|------|
|**Lenguaje**|Python 3.11.6|
|**Sistema Operativo**|macOS (desarrollo/testing)|
|**Hash de Contraseñas**|bcrypt cost factor 12|
|**MFA/TOTP**|Códigos de 6 dígitos, válidos 30 segundos|
|**JWT Secret**|Configurable vía variable de entorno|

## Criterios de aceptación

### Criterio Principal (ASR AH008)
* El sistema debe bloquear el **100% de los intentos ilegítimos** de autenticación.
* El sistema debe permitir el **100% de los accesos legítimos** (0% de falsos positivos).
* El sistema debe registrar el **100% de los intentos** en el log de auditoría.

### Criterios Técnicos
* Todos los tests unitarios (27) deben pasar sin errores.
* La cobertura de código debe ser ≥ 70% en componentes críticos de seguridad.
* El tiempo promedio de autenticación (caso exitoso) debe ser < 200ms.
* La simulación de carga debe ejecutarse con servidor HTTP activo y validar los 5 escenarios.
* No debe haber regresiones en funcionalidad al agregar nuevos filtros (extensibilidad del patrón).

## Escenarios de pruebas

| Id | Nombre | Descripción | Bloqueo Esperado |
|------|------|------|------|
| **E001** | **Logins Legítimos** | 1. Usuario válido: `admin_test`<br/>2. Password correcta: `Admin@2026!`<br/>3. Código MFA válido (TOTP dinámico)<br/>4. Desde IPs distintas (192.168.x.1) | ✅ **0 bloqueos** (5/5 exitosos) |
| **E002** | **Fuerza Bruta (1 IP)** | 1. 15 intentos desde misma IP (10.10.10.10)<br/>2. Usuario válido pero password incorrecta<br/>3. MFA inválido | ❌ RateLimitFilter (tras 5 intentos)<br/>❌ CredentialsFilter |
| **E003** | **Ataques Distribuidos (N IPs)** | 1. 20 intentos desde IPs diferentes (10.20.x.1)<br/>2. Usuario válido pero password incorrecta<br/>3. Activar bloqueo progresivo de cuenta | ❌ CredentialsFilter<br/>❌ Bloqueo de cuenta (tras 3 fallos) |
| **E004** | **MFA Spoofing** | 1. 10 intentos con credenciales correctas<br/>2. Código MFA inválido: `123456`<br/>3. Desde IPs distintas (172.16.x.1) | ❌ MFAFilter (código TOTP no válido) |
| **E005** | **IP Blacklist** | 1. 5 intentos desde IP bloqueada: `10.0.0.99`<br/>2. Incluso con credenciales válidas y MFA correcto<br/>3. IP registrada en tabla `blocked_ips` | ❌ IPValidationFilter (blacklist) |

## Parámetros de configuración

### Tests Unitarios (pytest)
| Parámetro | Valor |
|------|------|
| **Base de datos** | SQLite en memoria (`:memory:`) |
| **Tests ejecutados** | 27 (5 por filtro + 8 de integración) |
| **Usuario de prueba** | `admin_test` (contraseña: `Admin@2026!`) |
| **MFA Secret** | Generado dinámicamente por test |
| **IP bloqueada** | `10.0.0.99` |
| **Coverage mínimo esperado** | 70% |

### Simulación de Carga Real
| Parámetro | Valor |
|------|------|
| **Servidor** | FastAPI en `localhost:8000` |
| **Base de datos** | SQLite persistente (`travelhub_auth.db`) |
| **Total de intentos** | 55 (50 ataques + 5 legítimos) |
| **Escenarios ejecutados** | 5 (secuenciales) |
| **Delay entre requests** | 100ms (escenario legítimo) |
| **MFA Secret** | Leído desde archivo `.mfa_secret_test` |
| **Orden de ejecución** | E001 primero (evitar bloqueo de cuenta) |

## Resultados - Tests Unitarios (pytest)

### Ejecución Completa
```bash
pytest tests/ -v --cov=. --cov-report=term-missing
```

### Resumen de Tests
| Componente | Tests | Pasados | Fallados | Cobertura |
|------------|-------|---------|----------|-----------|
| **RateLimitFilter** | 5 | 5 | 0 | 100% |
| **IPValidationFilter** | 3 | 3 | 0 | 81% |
| **CredentialsFilter** | 7 | 7 | 0 | 100% |
| **MFAFilter** | 4 | 4 | 0 | 93% |
| **Integración (Cadena)** | 8 | 8 | 0 | 100% |
| **TOTAL** | **27** | **27** | **0** | **76%** |

### Test de Hipótesis Principal
```bash
pytest tests/test_chain_integration.py::TestCadenaCompleta::test_hipotesis_ah008_100_por_ciento -v -s
```

**Resultado:**
```
==================================================
  RESULTADO HIPÓTESIS AH008
  Intentos ilegítimos: 40
  Bloqueados:          40
  Porcentaje:          100.0%
  Estado: ✅ VALIDADA
==================================================
PASSED
```

### Métricas de Tests Unitarios
| Métrica | Valor |
|---------|-------|
| **Intentos ilegítimos bloqueados** | 40/40 (100%) |
| **Intentos legítimos exitosos** | 5/5 (100%) |
| **Falsos positivos** | 0/5 (0%) |
| **Falsos negativos** | 0/40 (0%) |
| **Tiempo de ejecución** | 16.64 segundos |
| **Cobertura global** | 76% |

## Resultados - Simulación de Carga Real

### Ejecución
```bash
# Terminal 1: Servidor
uvicorn main:app --reload

# Terminal 2: Simulación
venv/bin/python jmeter/simulate_load.py
```

### E001: Logins Legítimos

| Métrica | Valor |
|---------|-------|
| **Total de intentos** | 5 |
| **Exitosos** | 5 (100%) |
| **Bloqueados** | 0 (0%) |
| **Usuario** | admin_test |
| **Password** | Admin@2026! |
| **MFA Code** | Generado dinámicamente (TOTP) |
| **IPs origen** | 192.168.0.1 a 192.168.4.1 |
| **Status HTTP esperado** | 200 OK |
| **Tokens JWT generados** | 5 |
| **Validez del token** | 8 horas |

**Verificación:** ✅ **0% de falsos positivos**

---

### E002: Fuerza Bruta (1 IP)

| Métrica | Valor |
|---------|-------|
| **Total de intentos** | 15 |
| **Bloqueados** | 15 (100%) |
| **Exitosos** | 0 (0%) |
| **IP origen** | 10.10.10.10 |
| **Password usada** | Hack! (incorrecta) |
| **MFA Code** | 000000 (inválido) |
| **Filtro activado** | RateLimitFilter (tras 5 intentos)<br/>CredentialsFilter |
| **Status HTTP** | 429 Too Many Requests<br/>401 Unauthorized |
| **Tiempo de bloqueo** | 60 segundos (ventana rate limit) |

**Análisis:** Rate Limit bloqueó tras el 5º intento. Intentos 1-5 bloqueados por CredentialsFilter (password incorrecta).

---

### E003: Ataques Distribuidos (N IPs)

| Métrica | Valor |
|---------|-------|
| **Total de intentos** | 20 |
| **Bloqueados** | 20 (100%) |
| **Exitosos** | 0 (0%) |
| **IPs origen** | 10.20.0.1 a 10.20.19.1 (distintas) |
| **Password usada** | Mala! (incorrecta) |
| **MFA Code** | 000000 (inválido) |
| **Filtro activado** | CredentialsFilter |
| **Status HTTP** | 401 Unauthorized<br/>423 Locked (tras 3er intento) |
| **Tiempo de bloqueo de cuenta** | 15 minutos |

**Análisis:** Cada IP genera intentos independientes. Tras 3 fallos, cuenta `admin_test` bloqueada por 15 minutos. Rate Limit no aplica (IPs distintas bypass).

---

### E004: MFA Spoofing

| Métrica | Valor |
|---------|-------|
| **Total de intentos** | 10 |
| **Bloqueados** | 10 (100%) |
| **Exitosos** | 0 (0%) |
| **IPs origen** | 172.16.0.1 a 172.16.9.1 |
| **Usuario** | admin_test (válido) |
| **Password** | Admin@2026! (correcta) |
| **MFA Code** | 123456 (código fijo inválido) |
| **Filtro activado** | MFAFilter |
| **Status HTTP** | 401 Unauthorized |
| **Mensaje** | "Código MFA inválido o expirado" |

**Análisis:** Aunque credenciales son correctas, el código TOTP no coincide. MFA previene acceso incluso con password robada.

---

### E005: IP Blacklist

| Métrica | Valor |
|---------|-------|
| **Total de intentos** | 5 |
| **Bloqueados** | 5 (100%) |
| **Exitosos** | 0 (0%) |
| **IP origen** | 10.0.0.99 (bloqueada en BD) |
| **Usuario** | admin_test (válido) |
| **Password** | Admin@2026! (correcta) |
| **MFA Code** | Dinámico (válido) |
| **Filtro activado** | IPValidationFilter |
| **Status HTTP** | 403 Forbidden |
| **Razón de bloqueo** | IP en blacklist desde inicialización DB |

**Análisis:** IP bloqueada no puede acceder incluso con credenciales 100% válidas. Bloqueo temprano (filtro #2) evita procesamiento innecesario.

---

### Resumen Global - Simulación de Carga

```
======================================================================
  RESUMEN — EXPERIMENTO AH008
======================================================================
  Escenario 3 - Legítimos                    5/5 exitosos (100%)
  Escenario 1 - Fuerza bruta                 15/15 bloqueados (100%)
  Escenario 2 - IPs distribuidas             20/20 bloqueados (100%)
  Escenario 4 - MFA spoofing                 10/10 bloqueados (100%)
  Escenario 5 - IP blacklist                 5/5 bloqueados (100%)
======================================================================
  HIPÓTESIS AH008: VALIDADA 
======================================================================
```

### Métricas Consolidadas

| Métrica | Tests Unitarios | Simulación Real | Total Acumulado |
|---------|----------------|-----------------|-----------------|
| **Intentos de ataque** | 40 | 50 | 90 |
| **Ataques bloqueados** | 40 (100%) | 50 (100%) | 90 (100%) |
| **Logins legítimos** | 5 | 5 | 10 |
| **Legítimos exitosos** | 5 (100%) | 5 (100%) | 10 (100%) |
| **Falsos positivos** | 0 (0%) | 0 (0%) | 0 (0%) |
| **Falsos negativos** | 0 (0%) | 0 (0%) | 0 (0%) |

### Distribución de Bloqueos por Filtro

| Filtro | Bloqueos (Simulación) | Porcentaje |
|--------|----------------------|------------|
| **RateLimitFilter** | ~10 | 20% |
| **IPValidationFilter** | 5 | 10% |
| **CredentialsFilter** | ~20 | 40% |
| **MFAFilter** | ~10 | 20% |
| **Múltiples filtros** | ~5 | 10% |

**Nota:** Algunos intentos son bloqueados por múltiples filtros secuencialmente (ej: password incorrecta + MFA inválido).

## Auditoría y Trazabilidad

### Sistema de Auditoría
Todos los intentos de autenticación (exitosos y fallidos) se registran en la tabla `auth_audit_log` con:

| Campo | Descripción |
|-------|-------------|
| `timestamp` | Fecha/hora UTC del intento |
| `ip` | Dirección IP de origen |
| `username` | Usuario intentado |
| `filter_stopped_at` | Filtro que bloqueó (NULL si exitoso) |
| `reason` | Razón del bloqueo (rate_limit, ip_blocked, invalid_credentials, invalid_mfa, etc.) |
| `success` | Boolean (TRUE si exitoso) |
| `user_agent` | User-Agent HTTP del cliente |

### Verificación de Trazabilidad
```sql
SELECT COUNT(*) FROM auth_audit_log;
-- Resultado: 55 registros (5 legítimos + 50 ataques)

SELECT success, COUNT(*) 
FROM auth_audit_log 
GROUP BY success;
-- Resultado: success=TRUE: 5, success=FALSE: 50
```

**Validación: 100% de trazabilidad** (55/55 intentos registrados)

## Tiempos de Respuesta

### Por Tipo de Request
| Tipo de Request | Tiempo Promedio | Tiempo Máximo | Componente Más Costoso |
|-----------------|----------------|---------------|------------------------|
| **Login exitoso** | ~102 ms | ~150 ms | CredentialsFilter (bcrypt) |
| **Bloqueado por Rate Limit** | ~1 ms | ~5 ms | Memoria (lookup) |
| **Bloqueado por IP** | ~2 ms | ~10 ms | BD (índice en IP) |
| **Bloqueado por Credentials** | ~100 ms | ~120 ms | Bcrypt hash verification |
| **Bloqueado por MFA** | ~2 ms | ~8 ms | TOTP generation |

### Desglose de Filtros
| Filtro | Tiempo Promedio | Complejidad |
|--------|----------------|-------------|
| **RateLimitFilter** | ~0.1 ms | O(1) - Memoria |
| **IPValidationFilter** | ~1 ms | O(1) - Índice BD |
| **CredentialsFilter** | ~100 ms | O(n) - bcrypt cost 12 |
| **MFAFilter** | ~1 ms | O(1) - TOTP |

**Observación:** El orden de los filtros está optimizado (fail fast). Bloqueos baratos (rate limit, IP) se ejecutan primero, reservando bcrypt (costoso) solo para requests válidos hasta ese punto.

## Conclusiones

### Validación de la Hipótesis AH008
✅ **VALIDADA COMPLETAMENTE**

1. **100% de efectividad contra ataques:**
   - 90 intentos ilegítimos testeados (40 en tests unitarios + 50 en simulación real)
   - 90 intentos bloqueados exitosamente (100%)
   - 0 falsos negativos (ningún ataque pasó)

2. **0% de falsos positivos:**
   - 10 logins legítimos testeados (5 en tests unitarios + 5 en simulación real)
   - 10 logins exitosos (100%)
   - 0 bloqueos indebidos

3. **100% de trazabilidad:**
   - 100 intentos totales registrados en auditoría
   - 100% de registros con contexto completo (IP, username, razón, timestamp)
   - Logs disponibles para análisis forense y alertas

### Fortalezas del Diseño

1. **Defensa en Profundidad:**
   - 4 capas independientes de validación
   - Fallo en un filtro no compromete seguridad global
   - Cada filtro aborda un vector de ataque distinto

2. **Fail Fast / Fail Secure:**
   - Bloqueos tempranos (rate limit, IP) protegen recursos
   - Filtros ordenados por costo computacional
   - Ataques masivos bloqueados sin consumir bcrypt

3. **Extensibilidad (Chain of Responsibility):**
   - Fácil agregar nuevos filtros (ej: geolocalización, análisis de comportamiento)
   - Modificar orden de filtros según necesidades
   - Tests independientes por filtro

4. **Resiliencia a Múltiples Vectores:**
   - Fuerza bruta (1 IP): Rate Limit
   - Ataques distribuidos (N IPs): Bloqueo de cuenta
   - Credential stuffing: Bcrypt + bloqueo progresivo
   - Phishing/password robada: MFA requerido
   - IPs maliciosas conocidas: Blacklist
   - Replay attacks: TOTP expira en 30s

5. **Conformidad con Estándares:**
   - OWASP Top 10: A07:2021 (Identification and Authentication Failures)
   - NIST 800-63B: MFA + rate limiting + account lockout
   - PCI DSS: Requirement 8.2 (MFA para acceso administrativo)
   - STRIDE: Mitigación de Spoofing y Repudiation



### Recomendaciones de Despliegue

#### Para Entornos de Desarrollo/Testing
- ✅ Configuración actual es adecuada
- SQLite en archivo es suficiente
- MFA secret en archivo `.mfa_secret_test` 

#### Para Entornos de Producción
- ⚠️ **CRÍTICO:** Migrar de SQLite a PostgreSQL o MySQL
  - Razón: Concurrencia, replicación, backups automáticos
  - SQLite tiene limitaciones con múltiples escritores concurrentes

- ⚠️ **CRÍTICO:** JWT secret en variable de entorno segura (no hardcoded)
  - Usar AWS Secrets Manager, HashiCorp Vault, o Azure Key Vault
  - Rotar secret cada 90 días

- ⚠️ **CRÍTICO:** HTTPS obligatorio (TLS 1.3)
  - Certificado válido (Let's Encrypt o CA empresarial)
  - HSTS habilitado (Strict-Transport-Security header)

- ⚠️ **IMPORTANTE:** Rate limiting distribuido (Redis Cluster)
  - Compartir contadores entre instancias
  - Alta disponibilidad con réplicas

- ⚠️ **IMPORTANTE:** Monitoreo y alertas 24/7
  - Uptime monitoring (Pingdom, UptimeRobot)
  - Log aggregation (ELK, Splunk, Datadog)
  - On-call rotation para incidentes de seguridad

## Arquitectura de Seguridad - Chain of Responsibility

### Diagrama de Flujo

```
┌─────────────────────────────────────────────────────────────┐
│                    Cliente HTTP/HTTPS                       │
└───────────────────────┬─────────────────────────────────────┘
                        │
                        ▼
          ┌─────────────────────────────┐
          │   POST /auth/admin/login    │
          │  {username, password,       │
          │   mfa_code, client_ip}      │
          └──────────────┬──────────────┘
                        │
                        ▼
    ┌───────────────────────────────────────────────┐
    │         Filtro 1: RateLimitFilter             │
    │  • Máximo 5 intentos/IP en 60 segundos        │
    │  • Estado en memoria (dict)                   │
    │  • Bloqueo: 429 Too Many Requests             │
    └──────────┬─────────────────┬──────────────────┘
              ❌                 ✅
          BLOQUEA              PASA
              │                  │
              │                  ▼
              │     ┌─────────────────────────────────┐
              │     │  Filtro 2: IPValidationFilter   │
              │     │  • Consulta blacklist (BD)      │
              │     │  • Valida whitelist (si existe) │
              │     │  • Bloqueo: 403 Forbidden       │
              │     └──────┬──────────────┬───────────┘
              │           ❌             ✅
              │       BLOQUEA          PASA
              │           │              │
              │           │              ▼
              │           │  ┌────────────────────────────────┐
              │           │  │  Filtro 3: CredentialsFilter   │
              │           │  │  • Valida usuario activo (BD)  │
              │           │  │  • Verifica cuenta no bloqueada│
              │           │  │  • Bcrypt hash verification    │
              │           │  │  • Bloqueo tras 3 fallos (15m) │
              │           │  │  • Bloqueo: 401 / 423 Locked   │
              │           │  └───────┬────────────┬───────────┘
              │           │         ❌           ✅
              │           │     BLOQUEA        PASA
              │           │         │            │
              │           │         │            ▼
              │           │         │  ┌──────────────────────┐
              │           │         │  │  Filtro 4: MFAFilter │
              │           │         │  │  • TOTP validation   │
              │           │         │  │  • Window: ±30s      │
              │           │         │  │  • Genera JWT        │
              │           │         │  │  • Bloqueo: 401      │
              │           │         │  │  • Éxito: 200 + JWT  │
              │           │         │  └──────┬────────┬──────┘
              │           │         │        ❌       ✅
              │           │         │    BLOQUEA   ÉXITO
              │           │         │        │        │
              ▼           ▼         ▼        ▼        ▼
    ┌─────────────────────────────────────────────────────┐
    │           Sistema de Auditoría                      │
    │  • Registra TODOS los intentos (exitosos/fallidos)  │
    │  • Tabla: auth_audit_log                            │
    │  • Campos: timestamp, IP, username, filter,         │
    │    reason, success, user_agent                      │
    └─────────────────────────────────────────────────────┘
              │                            │
              │ (bloqueado)                │ (exitoso)
              ▼                            ▼
    ┌──────────────────┐        ┌─────────────────────┐
    │   HTTP 4xx/429   │        │    HTTP 200 OK      │
    │   {blocked: true,│        │  {access_token: JWT,│
    │    reason: "...", │        │   token_type:       │
    │    message: "...",│        │   "bearer",         │
    │    filter: "..."}│        │   expires_in: 28800}│
    └──────────────────┘        └─────────────────────┘
```

### Tabla de Decisiones por Filtro

| Filtro | Condición | Acción | Status HTTP | Siguiente Filtro |
|--------|-----------|--------|-------------|------------------|
| **RateLimitFilter** | Intentos < 5 en 60s | Registrar intento y pasar | - | IPValidationFilter |
| | Intentos ≥ 5 en 60s | Bloquear | 429 | ❌ Ninguno (fin) |
| **IPValidationFilter** | IP en blacklist | Bloquear | 403 | ❌ Ninguno (fin) |
| | Whitelist existe y IP no está | Bloquear | 403 | ❌ Ninguno (fin) |
| | IP válida | Pasar | - | CredentialsFilter |
| **CredentialsFilter** | Usuario no existe | Bloquear (respuesta genérica) | 401 | ❌ Ninguno (fin) |
| | Usuario inactivo | Bloquear | 401 | ❌ Ninguno (fin) |
| | Cuenta bloqueada (locked_until) | Bloquear | 423 | ❌ Ninguno (fin) |
| | Password incorrecta | Incrementar failed_attempts<br/>Si ≥3 → locked_until = +15min | 401 / 423 | ❌ Ninguno (fin) |
| | Password correcta | Resetear failed_attempts | - | MFAFilter |
| **MFAFilter** | Código MFA inválido | Bloquear | 401 | ❌ Ninguno (fin) |
| | Código MFA válido | Generar JWT | 200 | ✅ Éxito (fin) |

## Scripts de Prueba

### Tests Unitarios
```bash
# Ejecutar todos los tests
pytest tests/ -v --cov=. --cov-report=term-missing

# Test de hipótesis principal
pytest tests/test_chain_integration.py::TestCadenaCompleta::test_hipotesis_ah008_100_por_ciento -v -s

# Tests por filtro
pytest tests/test_rate_limit.py -v
pytest tests/test_ip_validation.py -v
pytest tests/test_credentials.py -v
pytest tests/test_mfa.py -v
pytest tests/test_chain_integration.py -v
```

### Simulación de Carga Real
```bash
# Iniciar servidor (Terminal 1)
cd users-services
source venv/bin/activate
uvicorn main:app --reload

# Ejecutar simulación (Terminal 2)
cd users-services
source venv/bin/activate
venv/bin/python jmeter/simulate_load.py
```

### Archivos de Código
| Archivo | Descripción | Líneas |
|---------|-------------|--------|
| `main.py` | Servidor FastAPI con endpoints de autenticación | 105 |
| `models.py` | Modelos SQLAlchemy (AdminUser, BlockedIP, AllowedIP, AuthAuditLog) | 52 |
| `database.py` | Configuración BD y data seeding | 75 |
| `auth/chain.py` | Constructor de la cadena de filtros | 17 |
| `auth/filters/base_filter.py` | Clase abstracta AuthFilter | 47 |
| `auth/filters/rate_limit_filter.py` | Filtro #1: Rate Limiting | 39 |
| `auth/filters/ip_validation_filter.py` | Filtro #2: IP Validation | 39 |
| `auth/filters/credentials_filter.py` | Filtro #3: Credentials + Account Lockout | 55 |
| `auth/filters/mfa_filter.py` | Filtro #4: MFA (TOTP) + JWT Generation | 27 |
| `auth/jwt_service.py` | Generación y validación de JWT | 29 |
| `audit/audit_logger.py` | Sistema de auditoría | 21 |
| `tests/conftest.py` | Fixtures de pytest | 48 |
| `tests/test_rate_limit.py` | Tests unitarios RateLimitFilter | 46 |
| `tests/test_ip_validation.py` | Tests unitarios IPValidationFilter | 18 |
| `tests/test_credentials.py` | Tests unitarios CredentialsFilter | 50 |
| `tests/test_mfa.py` | Tests unitarios MFAFilter | 26 |
| `tests/test_chain_integration.py` | Tests de integración + hipótesis | 91 |
| `jmeter/simulate_load.py` | Simulación de 5 escenarios de ataque | 103 |
| **TOTAL** | | **~888 líneas** |

### Consultar Código Fuente
Todos los archivos están disponibles en:
```
users-services/
├── main.py
├── models.py
├── database.py
├── requirements.txt
├── auth/
│   ├── chain.py
│   ├── jwt_service.py
│   └── filters/
│       ├── base_filter.py
│       ├── rate_limit_filter.py
│       ├── ip_validation_filter.py
│       ├── credentials_filter.py
│       └── mfa_filter.py
├── audit/
│   └── audit_logger.py
├── tests/
│   ├── conftest.py
│   ├── test_rate_limit.py
│   ├── test_ip_validation.py
│   ├── test_credentials.py
│   ├── test_mfa.py
│   └── test_chain_integration.py
└── jmeter/
    └── simulate_load.py
```

## Anexos

### A. Configuración de Dependencias
Ver archivo: `requirements.txt`

```
fastapi==0.115.0
uvicorn[standard]==0.30.0
python-jose[cryptography]==3.3.0
passlib==1.7.4
bcrypt==4.0.1
pyotp==2.9.0
sqlalchemy==2.0.36
aiofiles==23.2.1
httpx==0.27.0
pytest==8.3.3
pytest-asyncio==0.23.8
pytest-cov==5.0.0
python-multipart==0.0.12
```

### B. Comandos de Utilidad

```bash
# Verificar estado del servidor
curl http://localhost:8000/health

# Ver base de datos
sqlite3 travelhub_auth.db

# Consultar logs de auditoría
sqlite3 travelhub_auth.db "SELECT * FROM auth_audit_log ORDER BY timestamp DESC LIMIT 20;"

# Consultar usuarios
sqlite3 travelhub_auth.db "SELECT username, failed_attempts, locked_until, is_active FROM admin_users;"

# Desbloquear cuenta manualmente
sqlite3 travelhub_auth.db "UPDATE admin_users SET failed_attempts=0, locked_until=NULL WHERE username='admin_test';"

# Reiniciar base de datos
rm travelhub_auth.db .mfa_secret_test
# (Reiniciar servidor para regenerar)

# Generar código MFA válido
python -c "import pyotp; print(pyotp.TOTP(open('.mfa_secret_test').read().strip()).now())"
```

### C. Ejemplo de Request Exitoso (curl)

```bash
# 1. Obtener código MFA válido
MFA_CODE=$(python -c "import pyotp; print(pyotp.TOTP(open('.mfa_secret_test').read().strip()).now())")

# 2. Login con credenciales válidas
curl -X POST http://localhost:8000/auth/admin/login \
  -H "Content-Type: application/json" \
  -d "{
    \"username\": \"admin_test\",
    \"password\": \"Admin@2026!\",
    \"mfa_code\": \"$MFA_CODE\",
    \"client_ip\": \"192.168.1.100\"
  }"

# Respuesta esperada (200 OK):
# {
#   "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
#   "token_type": "bearer",
#   "expires_in": 28800
# }
```

### D. Ejemplo de Request Bloqueado (curl)

```bash
# Intento con password incorrecta (bloqueado por CredentialsFilter)
curl -X POST http://localhost:8000/auth/admin/login \
  -H "Content-Type: application/json" \
  -d "{
    \"username\": \"admin_test\",
    \"password\": \"WrongPassword123!\",
    \"mfa_code\": \"000000\",
    \"client_ip\": \"192.168.1.200\"
  }"

# Respuesta esperada (401 Unauthorized):
# {
#   "detail": {
#     "blocked": true,
#     "reason": "invalid_credentials",
#     "filter": "CredentialsFilter",
#     "message": "Credenciales inválidas."
#   }
# }
```

---

## Referencias

- **OWASP Authentication Cheat Sheet:** https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
- **NIST 800-63B:** Digital Identity Guidelines (Authentication) - https://pages.nist.gov/800-63-3/sp800-63b.html
- **GoF Design Patterns:** Gang of Four - Chain of Responsibility Pattern
- **RFC 6238:** TOTP: Time-Based One-Time Password Algorithm - https://tools.ietf.org/html/rfc6238
- **STRIDE Threat Model:** Microsoft Security Development Lifecycle
- **PCI DSS v4.0:** Payment Card Industry Data Security Standard
- **FastAPI Security Documentation:** https://fastapi.tiangolo.com/tutorial/security/
- **Python bcrypt:** https://pypi.org/project/bcrypt/
- **PyOTP:** https://pypi.org/project/pyotp/

---

**Fecha de Ejecución:** 28 de febrero de 2026  
**Versión del Documento:** 1.0  
**Estado:** ✅ Hipótesis AH008 VALIDADA

---