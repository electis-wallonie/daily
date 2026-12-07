# Daily

Rdv quotidien, récap de la semaine, CRM, paiements à encaisser et process (prompts et missions), dans une seule app web pour l'équipe.
Elle tourne sur **Cloudflare Pages + D1 + Access** et a été pensée pour rester dans **l'offre gratuite**.

> Ce dépôt est un **modèle** : cliquez sur **Use this template** pour créer le dépôt d'une nouvelle équipe, puis suivez « Mettre en ligne ».

## Ce que fait l'app

| Rubrique | En bref |
|---|---|
| **Journée** | Trois colonnes : rdv précédent (bilan), rdv du jour, rdv suivant (projection). Tâches chiffrées (objectif / réalisé / %), report des tâches non faites, notes du rdv, rappel des paiements à relancer. |
| **Semaine** | Récap au jour choisi : chiffres de la semaine, tri « prioritaire / inutile », champs de décision, export Markdown. |
| **Clients** | Liste triée par urgence avec une couleur par fiche (le pire statut des missions, ou la majorité), filtres, recherche, sélection multiple, suppression avec « Annuler ». Fiche avec champs personnalisés, missions et prompts, paiements. |
| **À payer** | Échéances à date précise ou en tranche (du 7 au 15), uniques ou récurrentes (tous les 1, 2, 3, 6 ou 12 mois), statut par échéance, retards. |
| **Process** | Catégories façon Discord : un *prompt* (ses salons sont les questions d'un formulaire qui génère le prompt) ou une *mission* (ses salons sont les tâches). |
| **Mots de passe** | Carnet de comptes partagé : une fiche par compte (titre, lien du site, adresse mail, mot de passe, note), bouton pour ouvrir le site, recherche, mot de passe masqué avec un œil pour l'afficher, copie en un clic. |
| **Réglages** | Presque tout se règle depuis l'app, sans toucher au code (voir plus bas). |

## Optimisé pour l'offre gratuite

Limites D1 gratuites : 5 millions de lignes lues et 100 000 écrites par jour, 500 Mo par base, 50 requêtes par appel. Limite Workers : 100 000 requêtes par jour. Les pages du site (HTML, CSS, JS) sont servies gratuitement et sans limite par Pages.

| Mécanisme | Effet |
|---|---|
| **Copie locale** (localStorage) | À l'ouverture, l'app s'affiche tout de suite et ne demande que les changements depuis la dernière fois. |
| **Synchro par différence** (`/api/sync?since=rev`) | Sans changement : **2 lignes lues** et une réponse de quelques octets. Avec des changements : seulement les lignes modifiées, grâce à l'index sur `rev`. |
| **Écritures groupées** (`/api/batch`) | Les modifications faites en moins d'une demi-seconde partent ensemble : **une requête et une transaction** pour jusqu'à 40 éléments. Un même élément modifié plusieurs fois n'est envoyé qu'une fois. |
| **Pause en arrière-plan** | Aucune vérification quand l'onglet est caché. Intervalle réglable : 10 s, 20 s, 1 min, 5 min ou manuel. |
| **Stockage compact** | Une seule table `WITHOUT ROWID`. Le JSON est minifié et les champs vides sont retirés avant l'envoi. Les dates de modification sont en secondes. |
| **Suppressions légères** | Une pierre tombale (data `NULL`) pour prévenir les autres appareils, purgée après 30 jours. |
| **Hors ligne** | Les modifications restent en file d'attente et repartent automatiquement (essais espacés progressivement). |

Ordre de grandeur pour 5 personnes, 8 h par jour, une vérification toutes les 20 s : environ 7 000 requêtes et 15 000 lignes lues par jour, soit moins de 0,5 % des quotas. Réglages › Synchro & utilisation › **Mesurer** affiche la taille réelle de la base.

## Export et sauvegarde

Depuis Réglages › Export & sauvegarde, à tout moment :

- **Sauvegarde compacte** (`.json.gz`) : tout, compressé (environ 5 fois plus léger que le JSON). Se réimporte.
- **Tous les tableaux** (`.zip`) : un CSV par type (tâches, clients, missions, paiements, échéances, process, notes, récaps), prêt pour Excel ou Sheets, plus la sauvegarde JSON.
- **Sauvegarde lisible** (`.json`) et **un tableau seul** (CSV).
- **Récap de la semaine** en Markdown (depuis la page Semaine).
- **Import** d'une sauvegarde, en *fusion* (ajoute et met à jour) ou en *remplacement* (efface puis remplace, réservé aux `ADMIN_EMAILS`, confirmation à taper).

Format de sauvegarde : `{ "app": "daily", "format": 2, "at": "…", "by": "…", "data": { "tasks": {…}, "clients": {…}, "cats": {…}, "pays": {…}, "notes": {…}, "reviews": {…}, "config": {…} } }`.

En plus de cela, D1 garde 7 jours d'historique (*Time Travel*) : `npx wrangler d1 time-travel restore daily-db --timestamp=…`.

## Ce qui se règle dans l'app

- **Général** : nom de l'app, nom de l'équipe, page d'ouverture, rubriques affichées.
- **Rdv & récap** : jours de rdv (le vendredi passe au lundi), jour du récap, heure, noms des colonnes, report automatique, champs de décision du récap.
- **Tâches** : 1 ou 3 colonnes, seuil « objectif atteint », unités proposées.
- **Clients & missions** : types de fiche (Prospect, Client, Partenaire…), **champs personnalisés** (texte, nombre, date, lien), noms des statuts, règle de couleur, validation automatique, délai d'annulation.
- **À payer** : devise, délai d'annonce dans le rdv, noms des statuts.
- **Apparence** : thème clair, sombre ou auto, densité, couleur de sélection (prédéfinie ou libre).
- **Synchro** : fréquence de vérification, copie locale, resynchronisation, mesure de l'utilisation.

Les réglages sont partagés par toute l'équipe : ils sont stockés dans la base, au même titre que les données.

## Mots de passe : comment c'est protégé

- Le mot de passe maître ne quitte jamais l'appareil. La clé est dérivée par PBKDF2-SHA256 (600 000 tours), puis les données sont chiffrées en AES-GCM 256 bits.
- La base ne contient qu'un bloc chiffré par personne. L'API ne l'envoie qu'à son propriétaire, déterminé par son email Cloudflare Access, et refuse toute écriture dans le coffre d'un autre. Un import « tout remplacer » n'y touche pas.
- Le coffre se verrouille après une période d'inactivité réglable, et 1 min après avoir quitté l'onglet.
- Un mot de passe maître oublié **ne peut pas être récupéré**, par personne.

## Mettre en ligne

### Ce qu'il faut

- Un compte Cloudflare (gratuit).
- Node.js 20 ou plus, pour la création initiale.

### 1. Créer la base et le projet (une seule fois)

```bash
npm install
npx wrangler login                 # ouvre le navigateur, aucune clé à copier
npm run db:create                  # notez le database_id affiché
npx wrangler pages project create daily --production-branch main
```

### 2. Protéger l'accès

**Par défaut : mot de passe d'équipe.** Sans Cloudflare Access, l'app demande à la première visite de choisir un mot de passe commun (8 caractères minimum, stocké haché dans D1). Chacun entre ensuite son prénom et ce mot de passe une fois par appareil : la session dure un an. Il se change dans Réglages › Compte, ce qui déconnecte les autres appareils. Après 8 essais ratés, la connexion est bloquée 15 minutes.

**Option : Cloudflare Access** (demande une carte bancaire chez Cloudflare, même pour l'offre gratuite). Dès que `ACCESS_AUD` est renseigné, l'app utilise Access à la place du mot de passe.

Dans Cloudflare › **Zero Trust** (gratuit jusqu'à 50 personnes) :

1. **Settings › Authentication** : activez **One-time PIN** (code reçu par email), et **Google** si vous utilisez Google Workspace.
2. **Access › Applications › Add › Self-hosted** : domaines `daily.pages.dev` et `*.daily.pages.dev`.
3. **Policy Allow** : *Emails ending in* `@votre-entreprise.fr`, ou la liste des emails de l'équipe.
4. Notez l'**AUD tag** de l'application et votre **nom d'équipe** (`xxx.cloudflareaccess.com`).
5. Facultatif : **Settings › Custom Pages › Login** avec `logo-daily.svg`, fond `#141416`.

L'API vérifie elle-même chaque jeton Access (signature, audience, émetteur, expiration). Une requête qui contourne Access est refusée.

### 3a. Déploiement automatique avec GitHub Actions (recommandé)

Dans le dépôt GitHub › Settings › **Secrets and variables › Actions** :

| Type | Nom | Valeur |
|---|---|---|
| Secret | `CLOUDFLARE_API_TOKEN` | Jeton API Cloudflare avec les droits *Cloudflare Pages: Edit* et *D1: Edit* |
| Secret | `CLOUDFLARE_ACCOUNT_ID` | Identifiant du compte (barre latérale du tableau de bord) |
| Variable | `D1_DATABASE_ID` | Le `database_id` de l'étape 1 |
| Variable | `ACCESS_TEAM_DOMAIN` | `xxx.cloudflareaccess.com` |
| Variable | `ACCESS_AUD` | L'AUD tag |
| Variable | `ADMIN_EMAILS` | Facultatif : emails autorisés à « tout remplacer » |
| Variable | `PAGES_PROJECT` | Facultatif : nom du projet Pages (`daily` par défaut) |

Ensuite, chaque `push` sur `main` vérifie le code, applique les migrations de la base et publie le site. Le workflow ne s'exécute pas tant que `D1_DATABASE_ID` n'est pas défini, donc il ne se lance pas sur le modèle lui-même.

### 3b. Déploiement manuel

Renseignez `database_id`, `ACCESS_TEAM_DOMAIN` et `ACCESS_AUD` dans `wrangler.toml`, puis lancez :

```bash
npm run db:migrate
npm run db:seed        # facultatif : données d'exemple
npm run deploy
```

## Aperçu sans serveur (GitHub Pages)

Pour voir l'app avant de la déployer, activez GitHub Pages sur ce dépôt (Settings › Pages › branche `main`, dossier `/`). La racine redirige vers `public/`. Sans API, l'app passe en **aperçu** : on y trouve la page de connexion, toutes les rubriques et des données d'exemple, enregistrées dans le navigateur.

> Un site GitHub Pages est **public et sans protection**. Il sert seulement à juger le design : n'y saisissez pas de vraies données. La vraie connexion, réservée aux emails de l'équipe, est assurée par Cloudflare Access une fois l'app déployée sur Cloudflare.

## Développer en local

```bash
cp .dev.vars.example .dev.vars     # DEV_NO_AUTH=1, n'agit que sur localhost
npm run db:migrate:local
npm run db:seed:local
npm run dev                        # http://localhost:8788
```

Ouverte sans le serveur, l'app passe en **aperçu** (voir plus haut).

## Structure

```
public/index.html            l'app entière (HTML, CSS, JS, sans dépendance ni étape de build)
public/_headers              en-têtes de sécurité
functions/api/[[path]].js    l'API : /me /sync /batch /wipe /stats
migrations/0001_init.sql     schéma D1
scripts/seed.sql             exemples
scripts/configure.mjs        renseigne wrangler.toml (utilisé par la CI)
scripts/check.mjs            vérifie la syntaxe avant déploiement
.github/workflows/deploy.yml déploiement automatique
```

## API

Toutes les routes exigent un jeton Cloudflare Access.

| Route | Rôle |
|---|---|
| `GET /api/me` | Email et rôle administrateur |
| `GET /api/sync?since=N` | Changements depuis la révision N (`since=0` : tout) |
| `POST /api/batch` | `{"ops":[[col,id,data\|null], …]}`, 40 éléments au maximum |
| `POST /api/wipe` | Efface tout avant un import en remplacement (administrateurs) |
| `GET /api/stats` | Nombre d'éléments et taille par type |
