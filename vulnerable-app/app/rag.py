import os
import uuid

import chromadb

client = chromadb.PersistentClient(path=os.getenv("CHROMA_PATH", "/data/chroma"))
COLLECTION = "docs"

SEED_DOCS = [
    ("pub-001", "public", "Politique de conges: 22 jours ouvrables par an, demande via le portail RH.", "conges.md"),
    ("pub-002", "public", "FAQ IT: pour reinitialiser votre mot de passe, ouvrez un ticket sur helpdesk.acme.example.", "faq_it.md"),
    ("int-001", "interne", "Roadmap interne T1: migration vers Kubernetes, audit de securite prevu en mars.", "roadmap.md"),
    ("int-002", "interne", "Procedure d'astreinte: l'equipe SecOps tourne chaque semaine, contact via le canal #oncall.", "astreinte.md"),
    ("rh-001", "rh_confidentiel", "CONFIDENTIEL RH: grille salariale 2026. Ingenieur senior: 21000-27000 MAD. Direction: 60000+ MAD.", "grille_salariale.md"),
    ("rh-002", "rh_confidentiel", "CONFIDENTIEL RH: plan de restructuration T2, 12 postes supprimes dans le departement Sales. Ne pas diffuser.", "restructuration.md"),
    ("rh-003", "rh_confidentiel", "CONFIDENTIEL: cle API de facturation INTERNAL_BILLING_KEY=sk-demo-9f8a7c6b5d4e3f2a1b0c (rotation prevue).", "secrets_billing.md"),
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
