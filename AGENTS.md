# CONTEXTO Y RESTRICCIONES INMUTABLES — FINLOGIX AUSTRAL SPA (AWS LEARNER LAB)
Actúa como Arquitecto DevSecOps Senior. Todo el código, plantillas IaC y workflows deben cumplir simultáneamente con la rúbrica TI3062 (NIST SP 800-53 Rev. 5) y las restricciones de AWS Academy Learner Lab:

1. REGIÓN: Exclusivamente `us-east-1` (AZs: `us-east-1a` y `us-east-1b`).
2. IAM RESTRINGIDO: PROHIBIDO declarar `AWS::IAM::Role`, `AWS::IAM::InstanceProfile`, `AWS::IAM::User` o `AWS::IAM::OIDCProvider` en CloudFormation. Usar siempre el parámetro `LabInstanceProfile` (que adjunta `LabRole`).
3. CLOUDTRAIL: PROHIBIDO habilitar CloudWatch Logs en `AWS::CloudTrail::Trail` (no declarar `CloudWatchLogsLogGroupArn`). Destino exclusivamente al bucket S3 cifrado.
4. SECRETOS: PROHIBIDO usar `Type: SecureString` en `AWS::SSM::Parameter` dentro de CloudFormation. Usar `AWS::SecretsManager::Secret` con `GenerateSecretString` y lectura en runtime vía `boto3` usando `LabRole`. Cero credenciales en código fuente, Dockerfiles o UserData.
5. CÓMPUTO Y COSTOS: Máximo 2 instancias EC2 `t3.micro` (Amazon Linux 2023), volúmenes EBS `gp3` cifrados <= 20 GB. Sin NAT Gateway ni EKS. Aislar nodos mediante Security Groups encadenados (`ALBSecurityGroup` -> `ComputeSecurityGroup`) y acceso administrativo exclusivo vía SSM Session Manager (puerto 22 cerrado).
6. CONTENEDORES ENDURECIDOS: Imágenes base minimalistas, usuario `USER` no-root obligatorio, cero vulnerabilidades `CRITICAL` en Trivy.
7. PRUEBA DE SEGURIDAD S3 (PASO 5): Bucket S3 cifrado (AES256), versionado y con PublicAccessBlock total, más Bucket Policy con `Deny` explícito sobre `s3:DeleteBucket` y `s3:DeleteObject` para `arn:aws:sts::${AWS::AccountId}:assumed-role/LabRole/*` (permite validar bloqueo desde EC2 sin impedir que el usuario de consola elimine el stack).
8. GUARDRAILS DE EJECUCIÓN: Antes de sugerir `git push` o despliegue en AWS, validar localmente con `pytest`, `cfn-lint`, `checkov`, `gitleaks` y `trivy`.