# Runbook de Validación Paso 5 y Cierre Seguro — FinLogix Austral SpA

Este documento detalla el procedimiento reproducible para ejecutar y documentar las **4 pruebas obligatorias de la rúbrica 4.1.5 (TI3062 / NIST SP 800-53 Rev. 5)** sobre el entorno desplegado en **AWS Academy Learner Lab (`us-east-1`)**, así como el cierre seguro de recursos para mantener el gasto en **\$0** al finalizar cada sesión.

---

## 1. Prerrequisitos de la Sesión

1. Iniciar el laboratorio en **AWS Academy Learner Lab** y esperar el estado **AWS: Ready** (círculo verde).
2. Copiar el bloque `[default]` desde **AWS Details -> AWS CLI** hacia `$HOME\.aws\credentials`.
3. Sincronizar credenciales STS hacia GitHub Secrets y validar identidad local:
   ```powershell
   .\scripts\sync_lab_creds.ps1
   ```
4. Confirmar que el último workflow **FinLogix DevSecOps Pipeline** en `main` finalizó en verde y que los stacks `finlogix-ecr` y `finlogix-platform` están en estado `CREATE_COMPLETE` o `UPDATE_COMPLETE`:
   ```powershell
   aws cloudformation describe-stacks --region us-east-1 --stack-name finlogix-platform --query "Stacks[0].StackStatus" --output text
   ```
5. Verificar que GitHub CLI (`gh`) y AWS CLI (`aws`) estén autenticados en la terminal PowerShell.

---

## 2. Prueba 1 — Bloqueo Shift-Left en Pipeline CI/CD (SA-11 / IA-5 / SC-7)

El objetivo es demostrar que los **Gates de seguridad** (`gate-1-secrets` con Gitleaks y `gate-2-iac` con Checkov) bloquean automáticamente cualquier cambio inseguro **antes** de alcanzar `deploy-aws`, sin contaminar la rama `main`.

> **Advertencia:** Ejecuta esta prueba siempre en la rama temporal `test/shift-left-block`. **Nunca** hagas commit ni push de secretos simulados ni de reglas abiertas `0.0.0.0/0` sobre `main`.

### Paso 2.1: Crear rama temporal desde `main`

```powershell
git checkout main
git pull origin main
git checkout -b test/shift-left-block
```

### Paso 2.2: Inyectar una falla controlada (elige Opción A, Opción B o ambas)

#### Opción A — Disparar `gate-1-secrets` (Gitleaks)

Agrega un archivo temporal con un patrón simulado tipo clave de acceso AWS construido en tiempo de ejecución en PowerShell (de modo que `main` permanezca libre de secretos):

```powershell
$p1 = "AKI" + "AIOSF"
$p2 = "ODNN7E" + "XAMPLE"
"AWS_TEST_KEY=$($p1)$($p2)" | Set-Content -Path "test_leak_demo.txt" -Encoding UTF8
```

#### Opción B — Disparar `gate-2-iac` (Checkov `CKV_AWS_24`)

En `infra/template.yaml`, dentro de `ComputeSecurityGroup.Properties`, agrega temporalmente una regla de ingreso SSH abierta a Internet:

```yaml
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
          Description: Prueba Shift-Left puerto 22 abierto (debe ser bloqueado por Checkov)
```

### Paso 2.3: Subir rama temporal y abrir Pull Request hacia `main`

```powershell
git add -A
git commit -m "test(shift-left): simular hallazgo de seguridad para validacion Gate 1/2"
git push -u origin test/shift-left-block

gh pr create `
  --base main `
  --head test/shift-left-block `
  --title "test: validar bloqueo Shift-Left (no mergear)" `
  --body "Prueba controlada Paso 5.1 para evidenciar bloqueo de Gitleaks y/o Checkov antes de deploy-aws."
```

### Paso 2.4: Capturar evidencia del bloqueo

```powershell
gh pr checks --watch
```

1. En GitHub (`Actions` o en la pestaña `Checks` del PR), verifica que:
   - `Gate 1 - Secret Scanning (Gitleaks)` y/o `Gate 2 - IaC Linting & Security (cfn-lint + Checkov)` fallen en **rojo** (`X`).
   - El job `Deploy Multi-AZ Platform to AWS Learner Lab` (`deploy-aws`) **no se ejecuta** (condición `needs: [gate-1-secrets, gate-2-iac, gate-3-containers]` + `github.ref == 'refs/heads/main'`).
2. Toma captura de pantalla del detalle del error en Gitleaks/Checkov y de la vista del Pull Request bloqueado.

### Paso 2.5: Limpiar el Pull Request y borrar la rama temporal sin mergear

```powershell
gh pr close --delete-branch
git checkout main
git branch -D test/shift-left-block
```

---

## 3. Pruebas 2, 3 y 4 — Ejecución Automatizada (`validate_abp.ps1`)

El script [validate_abp.ps1](file:///c:/Proyectos/finlogix-devsecops/scripts/validate_abp.ps1) lee dinámicamente los Outputs exactos del stack `finlogix-platform` en `us-east-1`:

| Recurso / Dato | Origen en `finlogix-platform` | Uso en Validación |
| :--- | :--- | :--- |
| `ALBDNSName` | Output `ALBDNSName` | Consultas `GET /health` en Prueba 2 y control positivo 3A |
| `InstanceAZ1Id` / `InstanceAZ2Id` | Outputs `InstanceAZ1Id`, `InstanceAZ2Id` | Stop/Start en Prueba 2 y envío SSM en Prueba 3B |
| `InstanceAZ1PublicIp` / `InstanceAZ2PublicIp` | Outputs + IP viva vía `ec2 describe-instances` | Pruebas de bloqueo TCP/HTTP directo en Prueba 3A |
| Bucket S3 de Auditoría | Output `S3BucketName` | Pruebas de `DenyDeleteFromLabRole` y `DenyInsecureTransport` en 3B |
| Secreto Runtime | Output `SecretArn` | Trazabilidad de lectura `GetSecretValue` en Prueba 4 |
| Trail de Auditoría | Recurso `AuditTrail` (`finlogix-audit-trail`) | Consulta `cloudtrail lookup-events` en Prueba 4 |

### Ejecución completa (Pruebas 2, 3A, 3B y 4)

```powershell
.\scripts\validate_abp.ps1
```

### Re-consulta de CloudTrail tras indexación (si algún evento reciente aún no aparece)

CloudTrail `LookupEvents` puede demorar entre 2 y 5 minutos en indexar llamadas API recién ejecutadas (`StopInstances`, `CreateUser`, `DeleteBucket`). Si falta algún evento en `prueba4_cloudtrail.txt`, vuelve a ejecutar únicamente la Prueba 4:

```powershell
.\scripts\validate_abp.ps1 -OnlyTest 4
```

### Evidencias generadas en `docs/evidencias/`

- `docs/evidencias/prueba2_failover.txt`: Línea base pre-falla, 25 peticiones HTTP 200 continuas con `InstanceAZ1Id` detenida (tráfico sobreviviente en `us-east-1b`), estado de `BackendTargetGroup` y recuperación automática de ambos targets a `healthy`.
- `docs/evidencias/prueba3a_red.txt`: Timeouts/bloqueos de acceso directo hacia puertos `8080`, `8000` y `22` en la IP pública de la instancia (`ComputeSecurityGroup`), contrastados con respuesta `200 OK` vía ALB.
- `docs/evidencias/prueba3b_iam_s3.json`: Evidencia ejecutada dentro de `InstanceAZ2Id` vía SSM (`LabRole`) con errores `AccessDenied` ante `iam:CreateUser`, `s3:DeleteBucket`, `s3:DeleteObject` y bloqueo de transporte sin TLS (`http://`).
- `docs/evidencias/prueba4_cloudtrail.txt` y `docs/evidencias/prueba4_cloudtrail.json`: Resumen tabular y respaldo JSON completo de eventos (`CreateStack`, `UpdateStack`, `GetSecretValue`, `StopInstances`, `CreateUser`, `DeleteBucket`).

---

## 4. Cierre Seguro del Laboratorio (`cleanup_lab.ps1`)

Al finalizar las pruebas y capturas, elimina todos los recursos para dejar el consumo de créditos en **\$0**:

```powershell
.\scripts\cleanup_lab.ps1
```

Para omitir la confirmación interactiva:

```powershell
.\scripts\cleanup_lab.ps1 -Force
```

El script verifica que estés usando el rol de consola del laboratorio (no `LabRole`), detiene temporalmente el logging de `finlogix-audit-trail`, vacía todas las versiones y marcadores de eliminación del bucket S3 `S3BucketName`, purga las imágenes de `logix-frontend` y `logix-backend` en ECR, y elimina en orden `finlogix-platform` y `finlogix-ecr` esperando `stack-delete-complete`.

---

## 5. Checklist de Capturas Requeridas para el Informe PDF (Rúbrica 4.1.5)

- [ ] **Despliegue CI/CD en Verde (Pipeline completo):** Captura del workflow `FinLogix DevSecOps Pipeline` en `main` mostrando `gate-1-secrets`, `gate-2-iac`, `gate-3-containers` y `deploy-aws` en verde, más el **GitHub Step Summary** con los Outputs del stack.
- [ ] **Aplicación Funcional Multi-AZ (`LogixPortal` + `LogixPay-API`):** Captura del navegador accediendo a `FrontendURL` (`http://<ALBDNSName>`) autenticado con las credenciales generadas por `Secrets Manager` (`AppSecret`), mostrando la tabla de liquidaciones y la Zona de Disponibilidad que atendió la solicitud.
- [ ] **Prueba 1 — Bloqueo Shift-Left (SA-11 / IA-5 / SC-7):** Captura del Pull Request en `test/shift-left-block` con los checks de Gitleaks y/o Checkov en **rojo** y el job `deploy-aws` omitido/bloqueado, más captura del log del hallazgo.
- [ ] **Prueba 2 — Alta Disponibilidad Multi-AZ (CP / SC-5):** Captura de consola EC2/Target Group mostrando `InstanceAZ1Id` detenida (`stopped` / `unused`) y evidencia de `docs/evidencias/prueba2_failover.txt` con las 25 respuestas `HTTP 200` continuas servidas desde `us-east-1b` y su posterior recuperación a `healthy`.
- [ ] **Prueba 3A — Segmentación de Red (SC-7):** Captura de `docs/evidencias/prueba3a_red.txt` (o consola PowerShell) demostrando timeout/rechazo en puertos directos `8080`, `8000` y `22` sobre la IP pública de EC2 vs acceso exitoso únicamente a través del ALB.
- [ ] **Prueba 3B — Mínimo Privilegio IAM y S3 (AC-6 / SC-8):** Captura de `docs/evidencias/prueba3b_iam_s3.json` mostrando ejecución desde EC2 (`assumed-role/LabRole`) con `AccessDenied` explícito en `iam:CreateUser`, `s3:DeleteBucket`, `s3:DeleteObject` y denegación de transporte sin TLS.
- [ ] **Prueba 4 — Auditoría y Trazabilidad (AU-2 / AU-12):** Captura de `docs/evidencias/prueba4_cloudtrail.txt` y/o consola de **AWS CloudTrail -> Event history** evidenciando `CreateStack`, `GetSecretValue`, `StopInstances`, `CreateUser` y `DeleteBucket` registrados.
- [ ] **Limpieza Final (\$0):** Captura de la ejecución exitosa de `.\scripts\cleanup_lab.ps1` confirmando `DELETE_COMPLETE` en `finlogix-platform` y `finlogix-ecr`.
