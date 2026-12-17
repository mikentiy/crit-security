import re
from typing import Sequence
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

STOP_WORDS = r"\b(server|client|daemon|runtime|service|edition|x64|x86|amd64|64-bit|32-bit|for|windows|linux|ubuntu|debian)\b"

def normalize_sw_name(name: str) -> str:
    s = (name or "").lower()
    s = re.sub(r"\([^)]*\)", " ", s)
    s = re.sub(r"\b\d+(\.\d+)+([-_a-z0-9]*)?", " ", s)
    s = re.sub(STOP_WORDS, " ", s)
    s = re.sub(r"[^a-zа-я0-9+#]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()

def parse_version(v: str | None) -> tuple[int, ...]:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in nums[:4]) if nums else (0,)

class BduSemanticMatcher:
    def __init__(self, threshold: float = 0.68) -> None:
        self.threshold = threshold
        self.vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1)

    def match_catalog_to_software(self, catalog_items: Sequence, software_list: Sequence) -> list[tuple]:
        """Возвращает пары (catalog_item, sw_item, similarity_score)."""
        if not catalog_items or not software_list:
            return []

        norm_sw = [(sw, normalize_sw_name(sw.name)) for sw in software_list if len(normalize_sw_name(sw.name)) >= 2]
        if not norm_sw:
            return []

        sw_corpus = [n for _, n in norm_sw]
        kw_items = [(it, normalize_sw_name(it.software_keyword)) for it in catalog_items if len(normalize_sw_name(it.software_keyword)) >= 2]
        if not kw_items:
            return []

        kw_corpus = [n for _, n in kw_items]
        tfidf = self.vectorizer.fit(sw_corpus + kw_corpus)
        sw_mat = tfidf.transform(sw_corpus)
        kw_mat = tfidf.transform(kw_corpus)
        sim_matrix = cosine_similarity(kw_mat, sw_mat)

        results = []
        for i, (it, kw_norm) in enumerate(kw_items):
            best_sw = None
            best_score = 0.0
            for j, (sw, sw_norm) in enumerate(norm_sw):
                # Прямое токен-совпадение или высокая косинусная близость n-грамм
                if kw_norm == sw_norm or (len(kw_norm) >= 4 and kw_norm in sw_norm.split()):
                    score = 1.0
                else:
                    score = float(sim_matrix[i, j])

                if score >= self.threshold and score > best_score:
                    if it.max_vulnerable_version:
                        cv, mv = parse_version(sw.version), parse_version(it.max_vulnerable_version)
                        if cv != (0,) and mv != (0,) and cv >= mv:
                            continue
                    best_score = score
                    best_sw = sw

            if best_sw is not None:
                results.append((it, best_sw, round(best_score, 3)))

        return results

bdu_matcher = BduSemanticMatcher(threshold=0.68)
