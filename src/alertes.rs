//! Alertes : quels évènements d'un tour méritent une notification du système, et avec quel texte.

const MAX: usize = 3; // au-delà (premier lancement, retour du réseau), une seule notification qui résume

/// Notifications `[(titre, texte)]` pour les évènements `[(quoi, mac)]` d'un tour.
/// `nom` donne le nom à afficher pour une adresse MAC.
pub fn alertes(ev: &[(String, String)], nom: impl Fn(&str) -> String) -> Vec<(String, String)> {
    let une = |(quoi, mac): &(String, String)| {
        if quoi == "Nouvel appareil" {
            Some((quoi.clone(), format!("{} a rejoint le réseau.", nom(mac))))
        } else {
            quoi.strip_prefix("Risque : ").map(|r| ("Risque détecté".to_string(), format!("{} : {r}", nom(mac))))
        }
    };
    let toutes: Vec<_> = ev.iter().filter_map(une).collect();
    if toutes.len() <= MAX {
        return toutes;
    }
    let risques = toutes.iter().filter(|a| a.0 == "Risque détecté").count();
    let texte = format!(
        "{} alertes : nouveaux appareils {}, risques {risques}. Détail dans le journal.",
        toutes.len(),
        toutes.len() - risques
    );
    vec![("Surveillance réseau".to_string(), texte)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(quoi: &str, n: u8) -> (String, String) {
        (quoi.to_string(), format!("aa:bb:cc:00:00:{n:02}"))
    }

    #[test]
    fn alertes_d_un_tour() {
        let nom = |mac: &str| format!("<{mac}>");
        let a = |titre: &str, texte: &str| (titre.to_string(), texte.to_string());

        // seuls les nouveaux appareils et les risques alertent
        let tour = [
            ev("Nouvel appareil", 1),
            ev("Connecté", 2),
            ev("IP 10.0.0.5 → 10.0.0.6", 2),
            ev("Port ouvert 23 (Telnet)", 3),
            ev("Risque : Telnet ouvert", 3),
            ev("Déconnecté", 4),
        ];
        assert_eq!(
            alertes(&tour, nom),
            [
                a("Nouvel appareil", "<aa:bb:cc:00:00:01> a rejoint le réseau."),
                a("Risque détecté", "<aa:bb:cc:00:00:03> : Telnet ouvert"),
            ]
        );
        assert!(alertes(&[ev("Connecté", 1), ev("Port fermé 80 (HTTP)", 1)], nom).is_empty());

        // jusqu'à 3 alertes : une notification chacune ; au-delà, une seule qui résume
        let trois: Vec<_> = (1..=3).map(|n| ev("Nouvel appareil", n)).collect();
        assert_eq!(alertes(&trois, nom).len(), 3);
        let mut cinq: Vec<_> = (1..=4).map(|n| ev("Nouvel appareil", n)).collect();
        cinq.push(ev("Risque : FTP ouvert", 4));
        assert_eq!(
            alertes(&cinq, nom),
            [a("Surveillance réseau", "5 alertes : nouveaux appareils 4, risques 1. Détail dans le journal.")]
        );
    }
}
