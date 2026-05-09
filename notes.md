Journal de Bord - Mobile Attack Surface Mapper

Étape 1 : Setup Environnement

Création du dossier projet et venv.

Installation de androguard==3.4.0a1 (Solution pour le bug greenlet sur Windows).

Installation de streamlit.

Étape 2 : Extraction Statique

Développement de extractor.py pour analyser le Manifest.

Objectif : Identifier les Activities avec android:exported="true".

Problèmes résolus : Compilation C++ échouée pour Greenlet -> Fixé par le choix d'une version compatible d'Androguard.

---

Étape 3.1 : Debugging

Correction de l'AttributeError dans extractor.py.

Ajout d'une vérification if element is not None pour éviter les crashs lors du parsing XML.

Utilisation de l'APK : DivaApplication.apk.

---

Journal de Bord - Mobile Attack Surface Mapper

Status : Environnement prêt, APK DivaApplication.apk détectée.

Code : >     * extractor.py : Version stable avec gestion d'erreurs XML.

app.py : Interface Streamlit complète avec métriques.

Technique : Utilisation de l'espace de nom {[http://schemas.android.com/apk/res/android}](http://schemas.android.com/apk/res/android}) pour lire les attributs du Manifest.

---

Étape 4 : Finalisation (Mai 2026)

Résumé des correctifs majeurs et améliorations :

- Androguard v4 : correction du bug d’import (`APK` n’est plus dans `androguard.core.bytecodes.apk`).
  - Mise en place d’un import compatible v3/v4 (fallback automatique).
  - Réduction du bruit des logs Androguard (désactivation du logger par défaut).
- Extraction Manifest fiable :
  - Extraction complète des composants `activity`, `service`, `receiver`.
  - Détection du statut exported :
    - `android:exported=true/false` si déclaré
    - sinon export implicite si `intent-filter` présent (comportement effectif utilisé en revue statique).
  - Collecte des intent-filters (actions/catégories/data) pour fournir des preuves dans l’UI.
- Risk Scoring (0–100%) :
  - 0–60 : ratio de composants exportés (surface d’attaque)
  - 0–40 : pondération des permissions sensibles (impact)
  - Détails du score exposés au dashboard (exported-score + permission-score).
- Dashboard Streamlit (refonte UI) :
  - Thème Dark “Cyber/Hacker” haut de gamme.
  - Visualisation Plotly : Donut Chart interactif Exported vs Private.
  - KPIs : Risk Score, Total Activities, Exported Components (+ severité).
  - Liste des entry points exportés avec warnings et preuves (intent-filters).
  - Ajout d’un bouton “Save JSON Report” pour exporter le résultat brut (utile pour le reporting LaTeX).

---

Étape 5 : Security Requirements (Final Demo) — Extraction Avancée (Mai 2026)

Objectif Auditor : aller au-delà du simple `exported=true` et détecter des patterns de configuration manifest pouvant augmenter fortement l'impact d'une compromission.

Entrées ajoutées (WHAT + WHY) :

- WHAT: Détection `android:allowBackup="true"` au niveau `<application>`.
WHY: En cas d’accès physique / debug / environnement permissif, le backup peut faciliter l’exfiltration de données applicatives (tokens, DB, shared prefs). Pour un auditeur, c’est un “impact multiplier”.
- WHAT: Détection `android:debuggable="true"` au niveau `<application>`.
WHY: Un build debuggable est un risque majeur (inspection runtime, instrumentation, bypass de contrôles). Pour un auditeur, c’est souvent un finding bloquant en production.
- WHAT: Détection des misconfigurations FileProvider (providers contenant “FileProvider”):
  - exported=true
  - grantUriPermissions absent / false
  - meta-data FILE_PROVIDER_PATHS manquante
  WHY: FileProvider mal configuré peut exposer des Content URIs et ouvrir des chemins d’accès aux fichiers internes selon la config. Un auditeur doit vérifier la surface de partage de fichiers et l’isolation.
- WHAT: Mise à jour du Risk Score pour inclure ces risques manifest (et augmenter fortement le score si Backup/Debuggable sont activés).
WHY: Le score doit refléter non seulement la surface (entry points) mais aussi les facteurs d’impact qui rendent l’exploitation plus grave.
- WHAT: Ajout d’un graphe Mermaid (Exported Components → Intent Filters) dans l’UI.
WHY: Pour un auditeur, une visualisation rapide aide à prioriser les points d’entrée (actions/catégories) sans parcourir manuellement le manifest.
- WHAT: Ajout d’une section UI dédiée “Critical Manifest Risks”.
WHY: Les erreurs manifest (backup/debuggable/providers) sont des “quick wins” de hardening; l’outil doit les mettre en évidence immédiatement.

---

Étape 6 : Professional Audit Features (Mai 2026)

- WHAT : Pour chaque **activity** exportée, génération d’une commande ADB (`adb shell am start -n package/classe`) + bouton **Copy to Clipboard** dans l’UI.
WHY : Un auditeur peut lancer rapidement les entry points sur un émulateur / device pour validation dynamique sans recopier à la main le nom complet du composant.
- WHAT : **Smart Permissions** — regroupement des permissions déclarées en catégories (Critical Privacy, Location, Storage, Dangerous/System) avec texte explicatif par permission.
WHY : Prioriser les revues Privacy & compliance (micro, caméra, SMS, stockage…) et communiquer clairement l’impact à un client non technique.
- WHAT : **Rapport HTML** téléchargeable (analyse complète : score, risques manifest, permissions catégorisées, entry points + ADB).
WHY : Livrable pro pour démo ou audit : partage hors Streamlit, archivage, insertion dans dossier de revue sans dépendre de captures d’écran.

**Conclusion — Étape 6 :**

L’outil est désormais un **Assistant d’audit et d’exploitation manifest complet** : surface d’attaque (exported + filtres), score de risque, risques manifest critiques, permissions catégorisées avec pédagogie, **commandes ADB visibles et copiables** pour tester chaque activité exportée, **table “Exploitation Roadmap”** (composant, niveau de risque, commande de test), graphe **Mermaid** intégré, exports **JSON + HTML** incluant les résultats machine et le graphe pour remise professorale / dossier client.