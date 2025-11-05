# TP Python Sécurité – Security App

## 1. Documentation des choix d’implémentation

### Authentication

**Hachage des mots de passe :**

- Utilisation de `werkzeug.security.generate_password_hash` et `check_password_hash`.
- Par défaut, PBKDF2-HMAC-SHA256 est utilisé avec un salt aléatoire et de nombreuses itérations pour protéger contre les attaques par force brute.

**Sessions :**

- Expiration après 30 minutes d’inactivité (`PERMANENT_SESSION_LIFETIME`).
- `last_activity` est mis à jour à chaque requête authentifiée (sliding expiration).
- Possibilité de rotation d’ID de session pour éviter la fixation de session.

**Verrouillage de compte :**

- Après 5 tentatives échouées, l’utilisateur est verrouillé pendant 15 minutes (`LOCKOUT_DURATION`).
- Chaque tentative est loggée.

---

### Authorization

**RBAC : trois rôles prédéfinis :**

- **Admin** : read, write, delete, admin
- **Editor** : read, write
- **Viewer** : read

- Décorateur `@require_permission` : protège les routes sensibles et logge toute tentative non autorisée.

---

### Input Validation

**Whitelist pour les formats autorisés :**

- **Email** : regex `^[\w\.-]+@[\w\.-]+\.\w+$`
- **Username** : 3-20 caractères alphanumériques
- **Password** : minimum 8 caractères, 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial
- **Age** : entier entre 13 et 120

**Protection contre XSS :**

- Méthode `sanitize_html()` qui échappe `< > " ' / &`.

**Détection d’injection SQL :**

- `detect_sql_injection()` analyse les entrées pour les mots-clés dangereux (`SELECT`, `DROP`, `--`, etc.).

---

### Logging & Audit

**SecurityAuditLogger** centralise les logs :

- Tentatives de connexion (`login_attempt`)
- Changements de permission (`permission_change`)
- Accès non autorisé (`unauthorized_access`)
- Anomalies détectées (`anomaly_detected`)
- Nouveauté : log dédié pour les tentatives d’enregistrement (`register_attempt`)

**Format :** JSON pour faciliter l’analyse et l’audit.

---

## 2. Réponses aux questions du TP

### 1) Quelle méthode de hachage utilisez-vous et pourquoi ?

- `werkzeug.security.generate_password_hash` / `check_password_hash`, qui implémente PBKDF2-HMAC-SHA256 avec salt et itérations.
- **Avantages** : résistance aux attaques par force brute, API simple et fiable, standard dans l’écosystème Flask.

---

### 2) Comment gérez-vous le renouvellement des sessions ?

- **Sliding expiration** : la session expire après 30 minutes d’inactivité.
- À chaque requête authentifiée, `last_activity` est mise à jour pour prolonger la session.

---

### 3) Que se passe-t-il après 5 tentatives de connexion échouées ?

- La clé de tentative associée au username est verrouillée pendant 15 minutes.
- Les tentatives échouées et le lockout sont loggés.
- En production, pour limiter le risque d’attaque DoS : CAPTCHA, lockout IP + username, backoff exponentiel, notifications email.

## 3. Tests de sécurité

Les JSON suivants sont tirés directement des logs

### 1) Injection SQL

```bash
{
  "timestamp": "2025-11-05T17:27:17.946875",
  "event_type": "ANOMALY_DETECTED",
  "user": "username=admin' OR '1'='1",
  "ip_address": "127.0.0.1",
  "severity": "WARNING",
  "details": 
    {
      "anomaly_type": "BRUTE_FORCE_LOCKOUT",
      "input": "username=admin' OR '1'='1 blabla"
    }
}
```

### 2) Injection XSS

```bash
{
  "timestamp": "2025-11-05T19:47:38.683665",
  "event_type": "REGISTER_ATTEMPT",
  "user": "<script>alert('xss')</script>",
  "ip_address": "127.0.0.1",
  "severity": "WARNING",
  "details": {
    "errors": [
      "Nom d'utilisateur : 3-20 caractères alphanumériques",
      "Mot de passe : min 8 caractères, 1 majuscule, 1 minuscule, 1 chiffre, 1 caractère spécial"
    ],
    "sanitized_username": "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;",
    "sanitized_email": "hacker@gmail.com"
  }
}
```

### 3) Brute Force

```bash
{
  "timestamp": "2025-11-05T18:44:13.688407",
  "event_type": "ANOMALY_DETECTED",
  "user": "hacker",
  "ip_address": "127.0.0.1",
  "severity": "WARNING",
  "details": 
    {
      "anomaly_type": "BRUTE_FORCE_LOCKOUT",
    }
}
```

### 4) Session Hijacking

```bash
{
  "timestamp": "2025-11-05T19:44:49.497028",
  "event_type": "UNAUTHORIZED_ACCESS",
  "user": "editor",
  "ip_address": "127.0.0.1",
  "severity": "WARNING",
  "details": {
    "resource": "admin_panel",
    "action": "admin"
  }
}
```

