//! Historique de présence : périodes en ligne d'un appareil sur les 7 derniers jours,
//! reconstituées à partir des évènements du journal (aucune table en plus).
use crate::{DB, ETAT, FORMAT_DATE};
use rusqlite::Connection;
use serde_json::{json, Value};

const JOURS: i64 = 7;

/// Périodes en ligne `(début, fin)` d'un appareil dans la fenêtre `[debut, fin]`.
/// `ev` : ses évènements du plus ancien au plus récent, `(date, vrai = arrivée, faux = départ)`.
/// Les dates sont des textes ISO locaux, comparables tels quels.
// shortcut: programme arrêté = aucun évènement, donc l'arrêt est compté dans l'état qui le précède (en ligne à tort
// si l'appareil l'était) ; journaliser les arrêts et démarrages du programme si cela devient gênant.
pub fn intervalles(
    ev: &[(String, bool)],
    en_ligne: bool,
    premier: &str,
    dernier: &str,
    debut: &str,
    fin: &str,
) -> Vec<(String, String)> {
    let dans = ev.partition_point(|(t, _)| t.as_str() < debut);
    // État au début de la fenêtre : celui laissé par le dernier évènement antérieur ; à défaut (journal purgé,
    // appareil récent) l'inverse du premier évènement connu ; sans aucun évènement, l'état actuel.
    let avant = if dans > 0 { ev[dans - 1].1 } else { ev.first().map_or(en_ligne, |e| !e.1) };
    let mut depuis = avant.then(|| debut.max(premier).to_string());
    let mut periodes = Vec::new();
    for (t, arrivee) in ev[dans..].iter().take_while(|(t, _)| t.as_str() <= fin) {
        if !*arrivee {
            periodes.extend(depuis.take().map(|d| (d, t.clone())));
        } else if depuis.is_none() {
            depuis = Some(t.clone());
        }
    }
    if let Some(d) = depuis {
        // « Déconnecté » manquant (programme arrêté entre-temps) : on s'arrête à la dernière fois vue.
        periodes.push((d, if en_ligne { fin } else { dernier.min(fin) }.to_string()));
    }
    periodes.retain(|(d, f)| d < f);
    periodes
}

fn secondes(debut: &str, fin: &str) -> i64 {
    let lire = |t| chrono::NaiveDateTime::parse_from_str(t, FORMAT_DATE);
    lire(debut).and_then(|d| lire(fin).map(|f| (f - d).num_seconds())).unwrap_or(0)
}

/// Ce que renvoient la route /presence et l'outil MCP : périodes, part du temps en ligne et nombre de coupures.
fn resume(mac: &str, periodes: &[(String, String)], debut: &str, fin: &str) -> Value {
    let en_ligne: i64 = periodes.iter().map(|(d, f)| secondes(d, f)).sum();
    json!({
        "mac": mac, "debut": debut, "fin": fin, "intervalles": periodes,
        "pourcent": (en_ligne as f64 * 100.0 / secondes(debut, fin).max(1) as f64).round(),
        "coupures": periodes.iter().filter(|(_, f)| f.as_str() < fin).count(),
    })
}

/// Arrivées et départs d'une MAC dans le journal, du plus ancien au plus récent.
fn lire(c: &Connection, mac: &str) -> rusqlite::Result<Vec<(String, bool)>> {
    let mut s = c.prepare(
        "SELECT t, quoi <> 'Déconnecté' FROM journal
         WHERE mac = ?1 AND quoi IN ('Nouvel appareil', 'Connecté', 'Déconnecté') ORDER BY t, id",
    )?;
    let lignes = s.query_map([mac], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let ev = lignes.collect();
    ev
}

/// Présence d'un appareil sur les 7 derniers jours ; `None` si la MAC est inconnue.
pub fn json(mac: &str) -> Option<Value> {
    let mac = mac.to_lowercase().replace("%3a", ":"); // un navigateur peut encoder les « : » de l'adresse
    let a = ETAT.lock().unwrap().appareils.get(&mac)?.clone(); // verrou ETAT rendu avant de prendre DB
    let maintenant = chrono::Local::now();
    let debut = (maintenant - chrono::Duration::days(JOURS)).format(FORMAT_DATE).to_string();
    let fin = maintenant.format(FORMAT_DATE).to_string();
    let ev = lire(&DB.lock().unwrap(), &mac).unwrap_or_default();
    Some(resume(&mac, &intervalles(&ev, a.en_ligne, &a.premier, &a.dernier, &debut, &fin), &debut, &fin))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBUT: &str = "2026-01-08T12:00:00";
    const FIN: &str = "2026-01-15T12:00:00";
    const ANCIEN: &str = "2025-06-01T08:00:00"; // première fois vu, bien avant la fenêtre

    fn ev(liste: &[(&str, bool)]) -> Vec<(String, bool)> {
        liste.iter().map(|(t, e)| (t.to_string(), *e)).collect()
    }

    /// Périodes d'un appareil vu pour la dernière fois à `dernier`, sous forme lisible.
    fn periodes(liste: &[(&str, bool)], en_ligne: bool, premier: &str, dernier: &str) -> Vec<(String, String)> {
        intervalles(&ev(liste), en_ligne, premier, dernier, DEBUT, FIN)
    }

    fn p(d: &str, f: &str) -> (String, String) {
        (d.to_string(), f.to_string())
    }

    #[test]
    fn sans_evenement_l_etat_actuel_vaut_pour_toute_la_fenetre() {
        assert_eq!(periodes(&[], true, ANCIEN, FIN), [p(DEBUT, FIN)]);
        assert_eq!(periodes(&[], false, ANCIEN, "2025-12-01T00:00:00"), []);
    }

    #[test]
    fn appareil_apparu_au_milieu() {
        let t = "2026-01-10T09:00:00";
        assert_eq!(periodes(&[(t, true)], true, t, FIN), [p(t, FIN)]);
        // « Nouvel appareil » déjà purgé du journal : la première fois vue borne quand même la période
        assert_eq!(periodes(&[], true, t, FIN), [p(t, FIN)]);
    }

    #[test]
    fn plusieurs_coupures() {
        let liste = [
            ("2026-01-09T10:00:00", false),
            ("2026-01-09T11:00:00", true),
            ("2026-01-12T20:00:00", false),
            ("2026-01-13T07:00:00", true),
        ];
        let attendu = [
            p(DEBUT, "2026-01-09T10:00:00"),
            p("2026-01-09T11:00:00", "2026-01-12T20:00:00"),
            p("2026-01-13T07:00:00", FIN),
        ];
        assert_eq!(periodes(&liste, true, ANCIEN, FIN), attendu);
        let r = resume("aa:bb:cc:00:00:01", &attendu, DEBUT, FIN);
        assert_eq!(r["coupures"], 2);
        assert_eq!(r["pourcent"], 93.0); // 12 h hors ligne sur 168
        assert_eq!(r["intervalles"][0], json!([DEBUT, "2026-01-09T10:00:00"]));
    }

    #[test]
    fn evenements_anterieurs_a_la_fenetre() {
        // parti avant la fenêtre, revenu dedans, reparti : la dernière période s'arrête au départ
        let liste = [
            ("2026-01-01T08:00:00", true),
            ("2026-01-05T08:00:00", false),
            ("2026-01-10T08:00:00", true),
            ("2026-01-11T08:00:00", false),
        ];
        let attendu = [p("2026-01-10T08:00:00", "2026-01-11T08:00:00")];
        assert_eq!(periodes(&liste, false, ANCIEN, "2026-01-11T07:57:00"), attendu);
        assert_eq!(resume("aa:bb:cc:00:00:01", &attendu, DEBUT, FIN)["coupures"], 1);
        // arrivé avant la fenêtre et jamais reparti
        assert_eq!(periodes(&liste[..1], true, ANCIEN, FIN), [p(DEBUT, FIN)]);
        // parti avant la fenêtre et jamais revenu
        assert_eq!(periodes(&liste[..2], false, ANCIEN, "2026-01-05T07:57:00"), []);
    }

    #[test]
    fn journal_purge() {
        // journal gardé 3 jours : rien avant le 12, et le premier évènement restant dit l'état d'avant
        let depart = [("2026-01-13T08:00:00", false)];
        assert_eq!(periodes(&depart, false, ANCIEN, "2026-01-13T07:57:00"), [p(DEBUT, "2026-01-13T08:00:00")]);
        let retour = [("2026-01-13T08:00:00", true)];
        assert_eq!(periodes(&retour, true, ANCIEN, FIN), [p("2026-01-13T08:00:00", FIN)]);
    }

    #[test]
    fn depart_non_journalise() {
        // hors ligne sans « Déconnecté » (programme arrêté entre-temps) : fin à la dernière fois vue
        let liste = [("2026-01-10T08:00:00", true)];
        let attendu = [p("2026-01-10T08:00:00", "2026-01-12T08:00:00")];
        assert_eq!(periodes(&liste, false, ANCIEN, "2026-01-12T08:00:00"), attendu);
    }

    #[test]
    fn lit_les_arrivees_et_departs_d_une_seule_mac() {
        let c = Connection::open_in_memory().unwrap();
        crate::creer_tables(&c).unwrap();
        let (moi, autre) = ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02");
        for (t, quoi, mac) in [
            ("2026-01-09T10:00:00", "Nouvel appareil", moi),
            ("2026-01-09T10:00:00", "Port ouvert : 80", moi),
            ("2026-01-09T11:00:00", "Connecté", autre),
            ("2026-01-09T12:00:00", "Déconnecté", moi),
            ("2026-01-09T13:00:00", "Connecté", moi),
        ] {
            c.execute(crate::AJOUT_JOURNAL, rusqlite::params![t, quoi, mac, "10.0.0.5", "Salon"]).unwrap();
        }
        let attendu = ev(&[("2026-01-09T10:00:00", true), ("2026-01-09T12:00:00", false), ("2026-01-09T13:00:00", true)]);
        assert_eq!(lire(&c, moi).unwrap(), attendu);
    }
}
