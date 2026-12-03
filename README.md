# UOV simplifié : signature numérique post-quantique (Oil and Vinegar)

Projet du cours de **Cryptographie Post-Quantique** (Programming Assignment n°10), ENICarthage 2026–2027, Dr. Amor Gueddana.

Ce projet implémente en Python une version **simplifiée et pédagogique** de **UOV** (*Unbalanced Oil and Vinegar*), un schéma de signature numérique conçu pour résister aux ordinateurs quantiques. Il le compare ensuite à l'implémentation réelle de UOV fournie par la bibliothèque **liboqs**.

> ⚠️ **Avertissement** : ce code est **éducatif**. Les paramètres sont volontairement petits et le code n'est pas protégé contre les attaques par canaux auxiliaires. **Ne l'utilisez jamais pour protéger de vraies données.**

---

## Sommaire

1. [Explication simple du projet](#1-explication-simple-du-projet)
2. [Comment ça marche (un peu plus en détail)](#2-comment-ça-marche-un-peu-plus-en-détail)
3. [Structure du projet](#3-structure-du-projet)
4. [Technologies utilisées](#4-technologies-utilisées)
5. [Prérequis et installation](#5-prérequis-et-installation)
6. [Lancer le projet](#6-lancer-le-projet)
7. [Tester le projet](#7-tester-le-projet)
8. [Comparaison avec liboqs (Tâche 5)](#8-comparaison-avec-liboqs-tâche-5)
9. [Résultats obtenus](#9-résultats-obtenus)
10. [Limites du projet](#10-limites-du-projet)
11. [Problèmes fréquents](#11-problèmes-fréquents)
12. [Références](#12-références)

---

## 1. Explication simple du projet

### À quoi sert une signature numérique ?

Une signature numérique est l'équivalent électronique d'une signature manuscrite. Elle permet de prouver deux choses :

- **le message vient bien de son auteur** ;
- **le message n'a pas été modifié** depuis qu'il a été signé.

Pour cela, on utilise deux clés :

| Clé | Qui la possède ? | À quoi elle sert ? |
|---|---|---|
| **Clé secrète** | uniquement le signataire | fabriquer une signature |
| **Clé publique** | tout le monde | vérifier une signature |

### Pourquoi « post-quantique » ?

Les signatures utilisées aujourd'hui (RSA, courbes elliptiques) reposent sur des problèmes qu'un ordinateur quantique assez puissant saurait résoudre. La **cryptographie post-quantique** propose des schémas qui s'appuient sur d'autres problèmes mathématiques, considérés comme difficiles même pour un ordinateur quantique.

UOV repose sur le problème suivant : **résoudre un grand système d'équations quadratiques** (des équations avec des termes comme x·y) sur un petit corps fini. Quand le système est « aléatoire », c'est très difficile.

### L'idée de UOV en une image

Imaginez un système d'équations dont les inconnues sont séparées en deux groupes :

- les **variables « vinaigre »** (*vinegar*),
- les **variables « huile »** (*oil*).

Le signataire construit les équations de façon à ce que **deux variables « huile » ne soient jamais multipliées entre elles**. Résultat :

> Si on choisit des valeurs au hasard pour le vinaigre, les équations deviennent **linéaires** en l'huile. Et un système linéaire se résout facilement (méthode de Gauss).

Mais si on publiait ces équations telles quelles, tout le monde pourrait faire pareil et forger des signatures. Alors le signataire **mélange les variables** avec une transformation secrète. Les équations obtenues forment la clé publique : elles ressemblent à un système quadratique quelconque, et sans le secret, elles sont très difficiles à résoudre.

- **Signer** = résoudre le système « facile » (avec le secret).
- **Vérifier** = simplement évaluer le système public « mélangé », ce qui ne demande aucun secret.

---

## 2. Comment ça marche (un peu plus en détail)

### Notations

- `q` : taille du corps fini (ici **16** ou **31**).
- `v` : nombre de variables vinaigre (entre 12 et 20 dans le sujet).
- `o` : nombre de variables huile (entre 6 et 10 dans le sujet).
- `m = o` : nombre d'équations.
- `n = v + o` : nombre total de variables.

### Génération des clés (`keygen`)

1. On tire au hasard `m` équations secrètes `F₁ … F_m` **sans aucun terme huile × huile**.
2. On tire au hasard une matrice `O` (de taille v × o). Elle définit la transformation secrète
   `T = [[I, O], [0, I]]`, qui est toujours inversible.
3. L'**espace secret « huile »** est l'ensemble des vecteurs `(−O·y, y)`.
4. La clé publique est `P(s) = F(T·s)`, c'est-à-dire que chaque équation publique est `Pₖ = Tᵀ · Fₖ · T`.

### Signature (`sign`)

1. On calcule `h = SHAKE256(sel ‖ message)` et on le transforme en `m` éléments du corps (le **sel** est un nombre aléatoire de 16 octets).
2. On choisit des valeurs **aléatoires** pour les `v` variables vinaigre.
3. On les remplace dans les équations secrètes : il reste un système **linéaire** de `m` équations en `o` inconnues (l'huile).
4. On le résout par élimination de Gauss. Si le système est **singulier**, on recommence avec d'autres valeurs vinaigre.
5. On obtient `x = (vinaigre, huile)` tel que `F(x) = h`.
6. La signature est `s = T⁻¹·x` (avec le sel).

### Vérification (`verify`)

1. On recalcule `h` à partir du message et du sel.
2. On évalue la clé publique : `P(s)`.
3. La signature est **valide** si et seulement si `P(s) = h`.

Cela fonctionne car `P(s) = F(T·s) = F(T·T⁻¹·x) = F(x) = h`.

---

## 3. Structure du projet

```
projet_Quantum/
├── README.md
├── results.txt              # résultat du benchmark (généré par vous)
└── uov_toy/
    ├── __init__.py          # expose Params, keygen, sign, verify...
    ├── field.py             # Tâche 1 : corps GF(16) / GF(31) par tables
    ├── linalg.py            # Tâche 1 : algèbre linéaire, élimination de Gauss
    ├── encoding.py          # sérialisation en octets (mesure des tailles)
    ├── scheme.py            # Tâches 2, 3, 4 : keygen, sign, verify
    ├── bench.py             # Tâche 5 : benchmark et comparaison liboqs
    └── tests/
        ├── __init__.py
        └── test_uov.py      # 12 tests unitaires
```

| Tâche du sujet | Fichier(s) |
|---|---|
| 1. Arithmétique GF(q) et algèbre linéaire | `field.py`, `linalg.py` |
| 2. Génération des clés | `scheme.py` (`keygen`) |
| 3. Signature | `scheme.py` (`sign`) |
| 4. Vérification | `scheme.py` (`verify`) |
| 5. Comparaison avec liboqs | `bench.py` |

---

## 4. Technologies utilisées

| Technologie | Rôle |
|---|---|
| **Python 3.9+** | langage du projet (testé avec 3.12 et 3.14) |
| **Bibliothèque standard Python** | `hashlib` (SHAKE256), `hmac`, `random`, `dataclasses`, `unittest` |
| **GF(16) et GF(31)** | corps finis, arithmétique par tables précalculées |
| **SHAKE256** | fonction de hachage extensible pour transformer le message en éléments du corps |
| **liboqs** (optionnel) | bibliothèque C de l'Open Quantum Safe contenant la vraie implémentation de UOV |
| **liboqs-python** (optionnel) | interface Python vers liboqs |
| **WSL / Ubuntu** (optionnel, Windows) | environnement Linux pour installer liboqs |

**Aucune dépendance externe n'est nécessaire** pour les Tâches 1 à 4. Seule la Tâche 5 (comparaison) demande liboqs.

---

## 5. Prérequis et installation

### Pour les Tâches 1 à 4 (suffisant pour lancer et tester le code)

- **Python 3.9 ou plus récent** (nécessaire pour `randbytes`).

Vérification :

```bash
python --version      # ou python3 --version
```

Il n'y a rien d'autre à installer.

### Pour la Tâche 5 (comparaison avec liboqs)

Sous **Windows**, le plus simple est de passer par **WSL (Ubuntu)**.

1. Installer WSL si besoin (dans PowerShell) :
   ```powershell
   wsl --install
   ```
2. Ouvrir Ubuntu, puis installer les outils de compilation :
   ```bash
   sudo apt update
   sudo apt install -y git cmake ninja-build build-essential python3-venv libssl-dev
   ```
3. Aller dans le projet (le disque `C:` de Windows se trouve sous `/mnt/c`) :
   ```bash
   cd /mnt/c/Learning/projet_Quantum
   ```
4. Créer un environnement virtuel et installer l'interface liboqs :
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install git+https://github.com/open-quantum-safe/liboqs-python.git
   ```
   La première importation compile liboqs : cela peut prendre **plusieurs minutes**.
5. Vérifier que UOV est disponible :
   ```bash
   python3 -c "import oqs; print([a for a in oqs.get_enabled_sig_mechanisms() if a.startswith('OV-')])"
   ```
   Vous devez voir `OV-Is`, `OV-Ip`, `OV-III`, `OV-V` et leurs variantes.

Sous **Linux** ou **macOS**, suivez directement les étapes 2 à 5 (avec les outils de votre système).

---

## 6. Lancer le projet

**Important : toutes les commandes se lancent depuis le dossier qui contient `uov_toy/`**, et non depuis l'intérieur de `uov_toy/`.

### Exemple complet en Python

```bash
python        # ou python3
```

```python
from uov_toy import Params, keygen, sign, verify

p = Params(q=16, v=12, o=6)          # paramètres (GF(16), 12 vinaigre, 6 huile)
pk, sk = keygen(p)                   # génération des clés

sig = sign(sk, b"hello")             # signature d'un message
print(verify(pk, b"hello", sig))     # True  : signature valide
print(verify(pk, b"hellO", sig))     # False : message modifié
print(sig.attempts)                  # nombre d'essais nécessaires (souvent 1)
```

Pour quitter : `exit()`.

### Essayer GF(31)

```python
p = Params(q=31, v=14, o=8)
pk, sk = keygen(p)
sig = sign(sk, b"hello")
print(verify(pk, b"hello", sig))     # True
```

### Contraintes sur les paramètres

- `q` doit valoir **16 ou 31**.
- `12 ≤ v ≤ 20` et `6 ≤ o ≤ 10` (contrainte du sujet).
- Pour expérimenter avec de très petits paramètres (par exemple pour suivre un calcul à la main) :
  ```python
  p = Params(16, 4, 2, strict=False)
  ```

---

## 7. Tester le projet

Lancer les 12 tests unitaires :

```bash
python -m unittest discover -s uov_toy/tests -t . -v
```

Résultat attendu : 12 lignes `ok`, puis `OK`.

### Ce que vérifient les tests

| Test | Vérifie |
|---|---|
| axiomes du corps | inverses, distributivité, associativité, commutativité (exhaustif) |
| valeurs connues | par exemple 3 × 7 = 9 dans GF(16), 7 × 9 = 1 dans GF(31) |
| élimination de Gauss | résout des systèmes aléatoires ; détecte un système singulier |
| encodage | sérialisation aller-retour ; rejet d'éléments hors plage et de remplissage non nul |
| cohérence clé publique / privée | `P(T⁻¹x) = F(x)` sur des entrées aléatoires |
| espace huile | la clé publique s'annule sur les vecteurs du sous-espace secret « huile » |
| signature valide | acceptée, pour GF(16) et GF(31) et plusieurs paramètres |
| message modifié | rejeté |
| signature modifiée | rejetée (un élément changé, mauvais sel) |
| mauvaise clé | rejetée |
| signature mal formée | renvoie `False` sans lever d'exception |
| validation des paramètres | valeurs interdites refusées |

---

## 8. Comparaison avec liboqs (Tâche 5)

Une fois liboqs installé (section 5), lancez le benchmark :

```bash
python3 -m uov_toy.bench
```

Pour conserver le résultat dans un fichier :

```bash
python3 -m uov_toy.bench > results.txt
```

Le programme affiche, pour trois jeux de paramètres de votre implémentation et pour toutes les variantes UOV de liboqs (`OV-Is`, `OV-Ip`, `OV-III`, `OV-V` et leurs variantes `-pkc` et `-pkc-skc`) :

- la taille de la clé publique et de la clé secrète (en octets),
- la taille de la signature (en octets),
- le temps de génération de clés, de signature et de vérification (en millisecondes).

Si liboqs n'est pas installé, le programme affiche `[liboqs unavailable ...]` et donne seulement les lignes de votre implémentation. Ce n'est pas une erreur.

> Le message `UserWarning: liboqs version ... differs from liboqs-python version ...` signifie que les versions de la bibliothèque et de son interface Python sont légèrement différentes. Il est sans gravité tant que le benchmark fonctionne, mais notez vos versions dans le rapport.

---

## 9. Résultats obtenus

Mesures effectuées sur la machine de développement (Windows + WSL Ubuntu, Python 3.14). Les **tailles** sont exactes et reproductibles ; les **temps** dépendent de la machine et ne sont qu'un ordre de grandeur.

| Schéma | Clé publique (o) | Clé secrète (o) | Signature (o) | Signature (ms) | Vérification (ms) |
|---|---:|---:|---:|---:|---:|
| Toy q=16, v=12, o=6 | 513 | 684 | 25 | 0,145 | 0,048 |
| Toy q=16, v=20, o=10 | 2 325 | 3 100 | 31 | 0,717 | 0,267 |
| Toy q=31, v=14, o=8 | 2 024 | 2 576 | 38 | 0,345 | 0,132 |
| OV-Is | 412 160 | 348 704 | 96 | 0,037 | 0,038 |
| OV-Ip | 321 300 | 278 087 | 135 | 0,031 | 0,042 |
| OV-III | 1 347 912 | 1 167 440 | 209 | 0,090 | 0,185 |
| OV-V | 3 232 320 | 2 801 024 | 275 | 0,240 | 0,568 |
| OV-Is-pkc | 66 576 | 348 704 | 96 | 0,031 | 0,080 |
| OV-Is-pkc-skc | 66 576 | 32 | 96 | 0,109 | 0,073 |

(Les autres variantes sont dans `results.txt`.)

### Ce qu'on en retient

- **Clés** : celles de UOV réel sont des centaines de fois plus grandes que celles du prototype, car la clé publique contient `m × n(n+1)/2` coefficients et `n` est beaucoup plus grand dans les vrais paramètres.
- **Signatures** : elles restent petites (quelques dizaines à quelques centaines d'octets) : c'est la caractéristique des schémas multivariés (signatures courtes, clé publique volumineuse).
- **Variantes `pkc` / `skc`** : elles remplacent une grande partie des clés par une graine courte. Les clés rétrécissent fortement, mais les opérations deviennent un peu plus lentes, car il faut régénérer les clés à l'usage. Vérifiez le sens exact de ces suffixes dans la documentation de liboqs avant de le citer dans un rapport.
- **Vitesse** : le code C de liboqs est optimisé ; il traite un problème bien plus grand en un temps comparable ou plus court que le prototype Python.

---

## 10. Limites du projet

- **Aucune sécurité réelle** : les paramètres (`v` de 12 à 20, `o` de 6 à 10) sont très petits ; les attaques connues les cassent facilement. Les paramètres réels du sujet pour OV-Is sont `q = 16`, `v = 112`, `o = 44`.
- **Pas de temps constant** : les accès aux tables dépendent des valeurs secrètes (risque d'attaques par canaux auxiliaires).
- **Clés non compressées** : le prototype stocke les clés en entier, alors que UOV réel utilise des graines.
- **Pas de nettoyage mémoire** : Python ne permet pas d'effacer proprement les secrets.
- **Matrice de masquage simple** : on utilise `T = [[I, O], [0, I]]`, la forme standard de UOV, qui rend l'espace huile facile à identifier pour l'étude.

---

## 11. Problèmes fréquents

| Problème | Cause et solution |
|---|---|
| `ModuleNotFoundError: No module named 'uov_toy'` | Vous n'êtes pas dans le bon dossier. Placez-vous dans le dossier qui **contient** `uov_toy/`. |
| `'python' n'est pas reconnu` (Windows) | Essayez `py` ou `python3`. |
| `AttributeError ... randbytes` | Python trop ancien : installez Python 3.9 ou plus. |
| `ValueError: assignment requires ...` | `v` ou `o` hors des plages du sujet. Modifiez les valeurs, ou utilisez `strict=False` pour expérimenter. |
| `sudo : le terme n'est pas reconnu` | Vous êtes dans PowerShell. Tapez `wsl` pour passer dans Ubuntu. |
| Mot de passe Ubuntu oublié | Dans PowerShell : `wsl -u root`, puis `passwd votre_nom`. |
| `bash: syntax error near unexpected token '('` | Du code Python a été tapé dans le terminal Bash. Lancez d'abord `python3`, puis saisissez le code. |
| Le benchmark affiche beaucoup de lignes `QRUOV-...` ou `SNOVA...` | Le filtre doit être `a.startswith("OV-")` dans `bench.py`. |
| `[liboqs unavailable: No module named 'oqs']` | liboqs-python n'est pas installé (ou l'environnement virtuel n'est pas activé : `source .venv/bin/activate`). |

---

## 12. Références

1. NIST, *Unbalanced Oil and Vinegar (UOV) — Specification* (soumission au processus de signatures additionnelles du NIST).
2. Open Quantum Safe, *liboqs : Post-Quantum Cryptographic Algorithms* — https://openquantumsafe.org
3. Open Quantum Safe, *liboqs-python* — https://github.com/open-quantum-safe/liboqs-python
4. Dr. Amor Gueddana, *Programming Assignment No 10 : Simplified UOV Multivariate Oil-and-Vinegar Digital Signatures*, ENICarthage, 2026–2027.
