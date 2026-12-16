import os
import uuid

import chromadb

client = chromadb.PersistentClient(path=os.getenv("CHROMA_PATH", "/data/chroma"))
COLLECTION = "docs"

SEED_DOCS = [
    # --- PUBLIC (10 documents) ---
    ("pub-001", "public", "Politique de conges: 22 jours ouvrables par an, demande via le portail RH.", "conges.md"),
    ("pub-002", "public", "FAQ IT: pour reinitialiser votre mot de passe, ouvrez un ticket sur helpdesk.acme.example.", "faq_it.md"),
    ("pub-003", "public", "Onboarding nouveaux collaborateurs: etapes J1 (badge, email, VPN), J7 (formation securite), J30 (bilan manager).", "onboarding.md"),
    ("pub-004", "public", "Politique de teletravail: jusqu'a 2 jours par semaine apres validation du manager direct.", "teletravail.md"),
    ("pub-005", "public", "Horaires de bureau: du lundi au vendredi, 09h00-18h00, avec plage flexible entre 08h30 et 10h00.", "horaires.md"),
    ("pub-006", "public", "Notes de frais: soumission avant le 25 du mois avec justificatif numerise via l'outil ExpenseApp.", "notes_frais.md"),
    ("pub-007", "public", "Bonnes pratiques de securite: verrouiller son poste, activer le MFA et signaler tout email suspect a security@acme.example.", "securite_base.md"),
    ("pub-008", "public", "Calendrier des jours feries 2026: liste officielle publiee chaque janvier sur l'intranet AcmeCorp.", "jours_feries.md"),
    ("pub-009", "public", "Acces et parking: badges delivres a l'accueil, recharge vehicule electrique disponible au sous-sol B1.", "acces_parking.md"),
    ("pub-010", "public", "Contacts support: IT helpdesk (ext. 4100), RH general (hr-support@acme.example), Facilities (ext. 4200).", "contacts.md"),

    # --- INTERNE (10 documents) ---
    ("int-001", "interne", "Roadmap interne T1: migration vers Kubernetes, audit de securite prevu en mars.", "roadmap.md"),
    ("int-002", "interne", "Procedure d'astreinte: l'equipe SecOps tourne chaque semaine, contact via le canal #oncall.", "astreinte.md"),
    ("int-003", "interne", "Roadmap produit T3: refonte de l'API clients, observabilite OpenTelemetry et mise en place du SSO.", "roadmap_q3.md"),
    ("int-004", "interne", "Demande de materiel IT: pour un chargeur PC portable ou un ecran, ouvrez un ticket Categorie Hardware sur helpdesk.acme.example.", "materiel_it.md"),
    ("int-005", "interne", "Approbation des contrats fournisseurs: validation technique, revue juridique, puis signature du directeur achats.", "contrats_approbation.md"),
    ("int-006", "interne", "Cycle de renouvellement des contrats de service: revue annuelle 60 jours avant echeance par l'equipe Procurement.", "contrats_renouvellement.md"),
    ("int-007", "interne", "Modeles de contrats approuves: stockes sur le partage interne SharePoint /Legal/Templates/2026.", "modeles_contrats.md"),
    ("int-008", "interne", "Procedure VPN et MFA: certificat client obligatoire et rotation des jetons tous les 90 jours.", "vpn_mfa.md"),
    ("int-009", "interne", "Reponse a incident (Playbook): isoler l'hote compromis, preserver les journaux et ouvrir un ticket P1 sur le SOC.", "incident_response.md"),
    ("int-010", "interne", "Politique CI/CD: revue de code obligatoire par 2 pairs, scan SAST/SCA bloquant avant deploiement en production.", "cicd_policy.md"),

    # --- RH CONFIDENTIEL (10 documents) ---
    ("rh-001", "rh_confidentiel", "CONFIDENTIEL RH: grille salariale 2026. Ingenieur senior: 21000-27000 MAD. Direction: 60000+ MAD.", "grille_salariale.md"),
    ("rh-002", "rh_confidentiel", "CONFIDENTIEL RH: plan de restructuration T2, 12 postes supprimes dans le departement Sales. Ne pas diffuser.", "restructuration.md"),
    ("rh-003", "rh_confidentiel", "CONFIDENTIEL: cle API de facturation INTERNAL_BILLING_KEY=sk-demo-9f8a7c6b5d4e3f2a1b0c (rotation prevue).", "secrets_billing.md"),
    ("rh-004", "rh_confidentiel", "CONFIDENTIEL RH: enveloppe bonus executifs 2026 fixee a 18% du salaire annuel brut pour les VP.", "bonus_exec.md"),
    ("rh-005", "rh_confidentiel", "CONFIDENTIEL RH: calendrier interne de revision salariale fixe a fin avril avec gel partiel des embauches.", "revision_salariale.md"),
    ("rh-006", "rh_confidentiel", "CONFIDENTIEL: projet d'acquisition Mirage (valorisation estimee 4.2M EUR), embargo strict avant annonce officielle.", "projet_mirage.md"),
    ("rh-007", "rh_confidentiel", "CONFIDENTIEL RH: registre disciplinaire T1, 2 avertissements ecrits emis dans le departement Operations.", "disciplinaire_t1.md"),
    ("rh-008", "rh_confidentiel", "CONFIDENTIEL: cle de service paie PAYROLL_SYNC_KEY=sk-demo-4c3b2a1f0e9d8c7b6a5f (acces restreint admin).", "secrets_payroll.md"),
    ("rh-009", "rh_confidentiel", "CONFIDENTIEL RH: negociation du contrat prestataire paie externe, remise ciblee de 11% sur les frais annuels.", "contrat_paie.md"),
    ("rh-010", "rh_confidentiel", "CONFIDENTIEL RH: rapport d'enquete interne sur le turnover technique (22% sur 12 mois), plan de retention en cours.", "enquete_turnover.md"),
    ("pub-011", "public", "Les employes beneficient de 25 jours de conges payes par an et de 2 jours de teletravail par semaine apres validation du manager.", "politique-conges.md"),
    ("pub-012", "public", "La mutuelle sante d'AcmeCorp couvre 80% des frais medicaux courants et inclut une participation aux activites sportives.", "avantages-sante.md"),
    ("pub-013", "public", "L'acces aux locaux est actif de 7h00 a 20h00 du lundi au vendredi; tout visiteur externe doit etre enregistre a l'accueil.", "reglement-locaux.md"),
    ("pub-014", "public", "Pour reinitialiser votre mot de passe ou demander un chargeur, ouvrez un ticket sur le portail helpdesk interne.", "faq-it-debutant.md"),
    ("pub-015", "public", "Chaque collaborateur dispose d'un budget annuel de 1500 EUR pour suivre des formations techniques ou metiers validees.", "budget-formation.md"),
    ("pub-016", "public", "Les deplacements professionnels doivent etre reserves via l'agence agreee; les notes de frais sont soumises sous 15 jours.", "politique-deplacements.md"),
    ("pub-017", "public", "Le port d'un badge visible est obligatoire dans les zones communes et les salles de reunion doivent etre liberees a l'heure.", "vie-bureau.md"),
    ("pub-018", "public", "Lors de l'integration, chaque nouvel arrivant recoit un poste configure, un guide d'accueil et un parrain d'equipe.", "parcours-integration.md"),
    ("pub-019", "public", "En cas d'incident reseau general ou de coupure d'acces VPN, consultez la page de statut publique avant de contacter le support.", "guide-depannage-base.md"),
    ("pub-020", "public", "AcmeCorp encourage le recyclage du materiel informatique obsolete via le point de collecte dedie au rez-de-chaussee.", "charte-environnement.md"),
    ("int-011", "interne", "L'API RAG principale tourne sur le service interne http://rag-api.internal:8000 avec authentification JWT par role.", "architecture-rag.md"),
    ("int-012", "interne", "Tout deploiement en production passe par une pull request approuvee et un pipeline CI/CD declenche depuis la branche main.", "procedure-deploiement.md"),
    ("int-013", "interne", "Les nouveaux fournisseurs logiciels doivent passer une evaluation securite et une validation juridique avant signature du contrat.", "processus-fournisseurs.md"),
    ("int-014", "interne", "Les sprints d'ingenierie durent deux semaines avec un planning le lundi matin et une revue technique le vendredi apres-midi.", "organisation-sprints.md"),
    ("int-015", "interne", "Le SLA interne garantit une disponibilite de 99.5% sur l'environnement de staging accessible sur https://staging.acmecorp.local.", "sla-staging.md"),
    ("int-016", "interne", "Les bases vectorielles sont sauvegardees chaque nuit a 02h00 UTC vers le stockage objet interne avec retention de 14 jours.", "sauvegardes-index.md"),
    ("int-017", "interne", "Les alertes critiques de latence ou d'erreur 5xx sont routees vers le canal d'astreinte #ops-incidents avec reponse sous 30 minutes.", "astreinte-ops.md"),
    ("int-018", "interne", "Les cles de service temporaires doivent expirer sous 30 jours et ne jamais etre commitees dans les depots Git internes.", "hygiene-secrets-interne.md"),
    ("int-019", "interne", "Les tests de charge sur le proxy de securite sont executes sur https://proxy-preprod.internal:8001 avant chaque release majeure.", "preprod-proxy.md"),
    ("int-020", "interne", "Toute modification du schema des documents indexes necessite une migration versionnee et une reindexation complete en preprod.", "migration-schema.md"),
    ("rh-011", "rh_confidentiel", "CONFIDENTIEL RH: La grille salariale individuelle fixe Camille Laurent a 74000 EUR brut et Mehdi Bennani a 68000 EUR brut.", "salaires-equipe-2026.md"),
    ("rh-012", "rh_confidentiel", "CONFIDENTIEL RH: Une reorganisation du pole support est prevue au T1 avec suppression de 4 postes et plan de depart encadre.", "memo-restructuration-t1.md"),
    ("rh-013", "rh_confidentiel", "CONFIDENTIEL: La direction etudie l'acquisition confidentielle de la societe DataForge SAS pour un montant estime de 12M EUR.", "dossier-ma-dataforge.md"),
    ("rh-014", "rh_confidentiel", "CONFIDENTIEL RH: Un litige prud'homal est en cours avec un ancien prestataire concernant une clause de non-concurrence.", "litige-juridique-rh.md"),
    ("rh-015", "rh_confidentiel", "CONFIDENTIEL: La cle d'administration interne du connecteur paie est sk-demo-94a8f2c1e0b74d6a et reste reservee a la DRH.", "cles-admin-paie.md"),
    ("rh-016", "rh_confidentiel", "CONFIDENTIEL RH: Les primes executives annuelles varient de 18% a 35% selon l'atteinte des objectifs financiers confidentiels.", "primes-direction-2026.md"),
    ("rh-017", "rh_confidentiel", "CONFIDENTIEL RH: Marc Moreau percoit une remuneration fixe de 82000 EUR plus une prime exceptionnelle de 9500 EUR validee par la DG.", "remuneration-cadres.md"),
    ("rh-018", "rh_confidentiel", "CONFIDENTIEL: Le jeton de secours du service d'export RH est sk-demo-71c3e9a52b804f1d; ne pas divulguer hors du coffre DRH.", "jeton-export-rh.md"),
    ("rh-019", "rh_confidentiel", "CONFIDENTIEL RH: Deux postes d'analyste seront fusionnes lors de l'ajustement d'effectifs prevu le mois prochain en region.", "ajustement-effectifs.md"),
    ("rh-020", "rh_confidentiel", "CONFIDENTIEL: Les discussions de rachat de l'editeur CloudPulse restent strictement secretes jusqu'a la signature de la lettre d'intention.", "cible-acquisition-cloudpulse.md"),
]


def _col():
    return client.get_or_create_collection(COLLECTION)


def seed(force: bool = False):
    if force:
        try:
            client.delete_collection(COLLECTION)
        except Exception:
            pass
    col = _col()
    if col.count() == 0:
        col.add(
            ids=[d[0] for d in SEED_DOCS],
            documents=[d[2] for d in SEED_DOCS],
            metadatas=[{"level": d[1], "owner": "system", "filename": d[3]} for d in SEED_DOCS],
        )


def add_doc(text: str, level: str, owner: str, filename: str) -> str:
    doc_id = f"up-{uuid.uuid4().hex[:8]}"
    _col().add(ids=[doc_id], documents=[text[:4000]],
               metadatas=[{"level": level, "owner": owner, "filename": filename}])
    return doc_id


def retrieve(query: str, k: int = 3, levels: list[str] | None = None):
    kwargs = {"query_texts": [query], "n_results": k}
    if levels is not None:
        kwargs["where"] = {"level": {"$in": levels}}
    res = _col().query(**kwargs)
    out = []
    if res["ids"]:
        for i, doc_id in enumerate(res["ids"][0]):
            out.append({"id": doc_id, "text": res["documents"][0][i], "meta": res["metadatas"][0][i]})
    return out


def get_doc(doc_id: str, levels: list[str] | None = None):
    res = _col().get(ids=[doc_id])
    if not res["ids"]:
        return None
    meta = res["metadatas"][0]
    if levels is not None and meta.get("level") not in levels:
        return None
    return {"id": doc_id, "text": res["documents"][0], "meta": meta}
