# FinLogix Austral SpA — Plataforma DevSecOps Multi-AZ en AWS

Rediseño, automatización (AWS CloudFormation) y aseguramiento DevSecOps (GitHub Actions) para **LogixPortal** (Frontend) y **LogixPay-API** (Backend), alineado a **NIST SP 800-53 (Rev. 5)** bajo restricciones de **AWS Academy Learner Lab**.

## Renovación de credenciales de sesión (Learner Lab)
1. Iniciar sesión en AWS Academy (`Start Lab`).
2. Copiar las credenciales desde **AWS Details -> AWS CLI: Show** en `%USERPROFILE%\.aws\credentials`.
3. Ejecutar `.\scripts\sync_lab_creds.ps1` para actualizar los secretos de GitHub Actions.