//! Exposition à Internet : redirections de ports ouvertes sur la box, lues en UPnP (IGD).
//! Lecture seule : rien n'est jamais ajouté ni supprimé sur la box.

use super::{ip_locale, nom_affiche, Etat, Parc, AGENT, AJOUT_JOURNAL, DB, ETAT, FORMAT_DATE};
use rusqlite::params;
use serde::Serialize;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

const LECTURE_S: u64 = 3600; // secondes entre deux lectures de la box
const ENTREES_MAX: u32 = 200; // plafond de redirections lues

#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct Redirection {
    port_externe: u16,
    protocole: String,
    ip: String, // appareil interne visé
    port_interne: u16,
    description: String,
    active: bool,
}

/// Adresse de la description de la box, lue dans l'en-tête LOCATION d'une réponse SSDP.
fn lire_location(reponse: &str) -> Option<&str> {
    reponse.lines().find_map(|l| {
        let (nom, valeur) = l.split_once(':')?;
        nom.trim().eq_ignore_ascii_case("location").then(|| valeur.trim())
    })
}

/// Début `http://ip:port` de `location`, seulement si elle pointe sur l'appareil `ip` qui a répondu :
/// une réponse SSDP ne doit pas pouvoir nous envoyer interroger une autre machine.
fn origine<'a>(location: &'a str, ip: &str) -> Option<&'a str> {
    let reste = location.strip_prefix("http://")?;
    let hote = &reste[..reste.find('/').unwrap_or(reste.len())];
    (hote.split(':').next() == Some(ip)).then(|| &location[..7 + hote.len()])
}

/// Contenu de la première balise `<nom>…</nom>`.
/// shortcut: recherche dans le texte, sans préfixe d'espace de noms ni décodage des entités (&amp;) ;
/// suffit aux box observées, à remplacer par un analyseur XML si une box écrit autrement.
fn balise<'a>(xml: &'a str, nom: &str) -> Option<&'a str> {
    let debut = xml.find(&format!("<{nom}>"))? + nom.len() + 2;
    let fin = xml[debut..].find(&format!("</{nom}>"))?;
    Some(xml[debut..debut + fin].trim())
}

/// Service de connexion Internet de la box dans sa description XML : `(type du service, adresse de contrôle)`.
/// L'adresse est toujours ramenée sur `origine` (http://ip:port de la box).
fn lire_controle(description: &str, origine: &str) -> Option<(String, String)> {
    description.split("<service>").skip(1).find_map(|s| {
        let genre = balise(s, "serviceType")?;
        let version = ["WANIPConnection", "WANPPPConnection"]
            .iter()
            .find_map(|n| genre.strip_prefix(&format!("urn:schemas-upnp-org:service:{n}:")))?;
        if version.is_empty() || !version.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let url = balise(s, "controlURL")?;
        let chemin = match url.strip_prefix("http://") {
            Some(reste) => &reste[reste.find('/')?..],
            None => url,
        };
        Some((genre.to_string(), format!("{origine}/{}", chemin.trim_start_matches('/'))))
    })
}

/// Une redirection, lue dans la réponse SOAP à `GetGenericPortMappingEntry`.
fn lire_entree(soap: &str) -> Option<Redirection> {
    Some(Redirection {
        port_externe: balise(soap, "NewExternalPort")?.parse().ok()?,
        protocole: Some(balise(soap, "NewProtocol")?.to_uppercase()).filter(|p| p == "TCP" || p == "UDP")?,
        ip: balise(soap, "NewInternalClient")?.parse::<Ipv4Addr>().ok()?.to_string(),
        port_interne: balise(soap, "NewInternalPort")?.parse().ok()?,
        description: balise(soap, "NewPortMappingDescription").unwrap_or("").chars().take(100).collect(),
        active: balise(soap, "NewEnabled") != Some("0"),
    })
}

/// Erreur SOAP qui marque la fin normale de la liste (index hors tableau), et non une panne.
fn fin_de_liste(soap: &str) -> bool {
    matches!(balise(soap, "errorCode"), Some("713" | "714"))
}

/// Évènements `(quoi, ip interne)` entre deux lectures : redirections apparues puis disparues.
fn comparer(avant: &[Redirection], apres: &[Redirection]) -> Vec<(String, String)> {
    let meme = |a: &Redirection, b: &Redirection| (a.port_externe, &a.protocole, &a.ip) == (b.port_externe, &b.protocole, &b.ip);
    let ecart = |l: &[Redirection], autre: &[Redirection], etat: &str| -> Vec<(String, String)> {
        l.iter()
            .filter(|r| !autre.iter().any(|x| meme(r, x)))
            .map(|r| (format!("Redirection Internet {etat} {}/{}", r.port_externe, r.protocole), r.ip.clone()))
            .collect()
    };
    [ecart(apres, avant, "ouverte"), ecart(avant, apres, "fermée")].concat()
}

/// Cherche la box en SSDP et renvoie `(type du service, adresse de contrôle)`.
fn decouvrir() -> Option<(String, String)> {
    let s = UdpSocket::bind((ip_locale().ok()?, 0)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let demande = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\n\
                   ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    s.send_to(demande.as_bytes(), "239.255.255.250:1900").ok()?;
    let mut tampon = [0u8; 2048];
    // quelques réponses au plus : la première qui décrit un service de connexion Internet gagne
    (0..8).find_map(|_| {
        let (n, de) = s.recv_from(&mut tampon).ok()?;
        let reponse = String::from_utf8_lossy(&tampon[..n]);
        let location = lire_location(&reponse)?;
        let origine = origine(location, &de.ip().to_string())?;
        lire_controle(&AGENT.get(location).call().ok()?.into_string().ok()?, origine)
    })
}

/// Redirections ouvertes sur la box, ou `None` si elle ne répond pas en UPnP (ou répond de travers).
fn lire() -> Option<Vec<Redirection>> {
    let (service, url) = decouvrir()?;
    let mut liste = Vec::new();
    for i in 0..ENTREES_MAX {
        let corps = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
             s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
             <u:GetGenericPortMappingEntry xmlns:u=\"{service}\"><NewPortMappingIndex>{i}</NewPortMappingIndex>\
             </u:GetGenericPortMappingEntry></s:Body></s:Envelope>"
        );
        let reponse = AGENT
            .post(&url)
            .set("Content-Type", "text/xml; charset=\"utf-8\"")
            .set("SOAPAction", &format!("\"{service}#GetGenericPortMappingEntry\""))
            .send_string(&corps);
        match reponse {
            Ok(r) => liste.push(lire_entree(&r.into_string().ok()?)?),
            // lecture incomplète : mieux vaut « non disponible » qu'une liste tronquée
            Err(ureq::Error::Status(500, r)) => return fin_de_liste(&r.into_string().unwrap_or_default()).then_some(liste),
            Err(_) => return None,
        }
    }
    Some(liste)
}

/// Appareil connu à cette IP, de préférence celui qui est en ligne (une IP peut avoir été réattribuée).
fn appareil<'a>(parc: &'a Parc, ip: &str) -> Option<(&'a String, &'a super::Appareil)> {
    parc.iter().filter(|(_, a)| a.ip == ip).max_by_key(|(_, a)| a.en_ligne)
}

/// État montré à l'extérieur (`/api` et outil MCP) : redirections avec le nom de l'appareil interne.
pub fn json(e: &Etat) -> Value {
    let liste: Vec<Value> = e
        .internet
        .iter()
        .flatten()
        .map(|r| {
            let mut v = json!(r);
            v["nom"] = json!(appareil(&e.appareils, &r.ip).map_or(String::new(), |(mac, a)| nom_affiche(mac, a)));
            v
        })
        .collect();
    json!({"disponible": e.internet.is_some(), "redirections": liste})
}

/// Lit la box au lancement puis toutes les heures, dans un fil à part ; journalise les changements.
pub fn surveiller() {
    std::thread::spawn(|| {
        let mut avant: Option<(String, Vec<Redirection>)> = None; // dernière lecture réussie, et son réseau
        let mut lecture: Option<(String, std::time::Instant)> = None; // dernière lecture tentée
        loop {
            let reseau = ETAT.lock().unwrap().reseau.clone();
            let a_jour = lecture.as_ref().is_some_and(|(r, t)| *r == reseau && t.elapsed().as_secs() < LECTURE_S);
            if reseau.is_empty() || a_jour {
                // aucun réseau accepté, ou box déjà lue : on revient voir si le réseau a changé
                std::thread::sleep(Duration::from_secs(30));
                continue;
            }
            let lu = lire();
            lecture = Some((reseau.clone(), std::time::Instant::now()));
            {
                let mut e = ETAT.lock().unwrap();
                if e.reseau != reseau {
                    continue; // changé pendant la lecture : résultat d'un autre réseau, à jeter
                }
                if let (Some((_, a)), Some(b)) = (avant.as_ref().filter(|(r, _)| *r == reseau), &lu) {
                    let t = chrono::Local::now().format(FORMAT_DATE).to_string();
                    let base = DB.lock().unwrap();
                    for (quoi, ip) in comparer(a, b) {
                        let (mac, nom) = appareil(&e.appareils, &ip)
                            .map_or((String::new(), "Appareil inconnu".to_string()), |(m, a)| (m.clone(), nom_affiche(m, a)));
                        if let Err(err) = base.execute(AJOUT_JOURNAL, params![t, quoi, mac, ip, nom]) {
                            eprintln!("Journal en échec : {err}");
                        }
                    }
                }
                e.internet = lu.clone();
            }
            if let Some(l) = lu {
                avant = Some((reseau, l));
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_ssdp() {
        let r = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
                 Location: http://192.168.1.1:5000/rootDesc.xml\r\nSERVER: Exemple/1.0 UPnP/1.1\r\n\r\n";
        assert_eq!(lire_location(r), Some("http://192.168.1.1:5000/rootDesc.xml"));
        assert_eq!(lire_location("HTTP/1.1 200 OK\r\nST: x\r\n\r\n"), None);
        assert_eq!(origine("http://192.168.1.1:5000/rootDesc.xml", "192.168.1.1"), Some("http://192.168.1.1:5000"));
        assert_eq!(origine("http://192.168.1.1/desc.xml", "192.168.1.1"), Some("http://192.168.1.1"));
        assert_eq!(origine("http://192.168.1.10:5000/x", "192.168.1.1"), None, "autre machine que celle qui répond");
        assert_eq!(origine("https://192.168.1.1/x", "192.168.1.1"), None);
    }

    #[test]
    fn adresse_de_controle() {
        let service = |genre: &str, url: &str| {
            format!("<service><serviceType>{genre}</serviceType><serviceId>x</serviceId><controlURL>{url}</controlURL></service>")
        };
        let wan = "urn:schemas-upnp-org:service:WANIPConnection:1";
        let xml = format!(
            "<root><device><serviceList>{}</serviceList><deviceList><device><serviceList>{}</serviceList></device></deviceList></device></root>",
            service("urn:schemas-upnp-org:service:Layer3Forwarding:1", "/ctl/L3F"),
            service(wan, "/ctl/IPConn"),
        );
        let attendu = Some((wan.to_string(), "http://192.168.1.1:5000/ctl/IPConn".to_string()));
        assert_eq!(lire_controle(&xml, "http://192.168.1.1:5000"), attendu);
        // adresse absolue : ramenée sur la box, même si elle désigne une autre machine
        let absolue = service(wan, "http://192.168.1.99:80/ctl/IPConn");
        assert_eq!(lire_controle(&absolue, "http://192.168.1.1:5000"), attendu);
        let ppp = service("urn:schemas-upnp-org:service:WANPPPConnection:1", "ctl/PPP");
        assert_eq!(lire_controle(&ppp, "http://192.168.1.1").unwrap().1, "http://192.168.1.1/ctl/PPP");
        assert_eq!(lire_controle(&service("urn:schemas-upnp-org:service:Layer3Forwarding:1", "/x"), "http://192.168.1.1"), None);
        assert_eq!(lire_controle(&service("urn:schemas-upnp-org:service:WANIPConnection:1\"x", "/x"), "http://192.168.1.1"), None);
    }

    fn entree(port: u16, protocole: &str, ip: &str) -> Redirection {
        Redirection {
            port_externe: port,
            protocole: protocole.into(),
            ip: ip.into(),
            port_interne: 80,
            description: "Camera".into(),
            active: true,
        }
    }

    #[test]
    fn entree_soap() {
        let soap = "<?xml version=\"1.0\"?><s:Envelope><s:Body><u:GetGenericPortMappingEntryResponse>\
            <NewRemoteHost></NewRemoteHost><NewExternalPort>8080</NewExternalPort><NewProtocol>tcp</NewProtocol>\
            <NewInternalPort>80</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient>\
            <NewEnabled>1</NewEnabled><NewPortMappingDescription>Camera</NewPortMappingDescription>\
            <NewLeaseDuration>0</NewLeaseDuration></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>";
        assert_eq!(lire_entree(soap), Some(entree(8080, "TCP", "192.168.1.50")));
        assert!(!lire_entree(&soap.replace("<NewEnabled>1", "<NewEnabled>0")).unwrap().active);
        assert_eq!(lire_entree(&soap.replace("192.168.1.50", "pas une ip")), None);
        assert_eq!(lire_entree(&soap.replace(">tcp<", ">autre<")), None);
        assert_eq!(lire_entree("<s:Envelope></s:Envelope>"), None);

        let erreur = |code: u16| format!("<s:Fault><detail><UPnPError><errorCode>{code}</errorCode></UPnPError></detail></s:Fault>");
        assert!(fin_de_liste(&erreur(713)));
        assert!(!fin_de_liste(&erreur(401)), "une autre erreur n'est pas une liste vide");
        assert!(!fin_de_liste(""));
    }

    #[test]
    fn deux_lectures() {
        let (a, b, c) = (entree(8080, "TCP", "192.168.1.50"), entree(554, "TCP", "192.168.1.51"), entree(8080, "UDP", "192.168.1.50"));
        assert!(comparer(&[a.clone(), b.clone()], &[b.clone(), a.clone()]).is_empty());
        assert_eq!(
            comparer(&[a.clone(), b.clone()], &[a.clone(), c]),
            [
                ("Redirection Internet ouverte 8080/UDP".to_string(), "192.168.1.50".to_string()),
                ("Redirection Internet fermée 554/TCP".to_string(), "192.168.1.51".to_string()),
            ]
        );
        assert_eq!(comparer(&[], &[a])[0].0, "Redirection Internet ouverte 8080/TCP");
    }

    #[test]
    fn json_expose() {
        let mut e = Etat::default();
        assert_eq!(json(&e), json!({"disponible": false, "redirections": []}));
        e.appareils.insert("aa:bb:cc:00:00:01".into(), super::super::Appareil { ip: "192.168.1.50".into(), nom: "Caméra".into(), ..Default::default() });
        e.internet = Some(vec![entree(8080, "TCP", "192.168.1.50"), entree(22, "TCP", "192.168.1.60")]);
        let v = json(&e);
        assert_eq!(v["disponible"], true);
        assert_eq!(v["redirections"][0]["nom"], "Caméra");
        assert_eq!(v["redirections"][0]["port_externe"], 8080);
        assert_eq!(v["redirections"][1]["nom"], "");
    }

    /// Interroge la vraie box, en lecture seule : cargo test --release vraie_box -- --ignored --nocapture
    #[test]
    #[ignore]
    fn vraie_box() {
        match lire() {
            Some(l) => println!("{} redirection(s) : {l:#?}", l.len()),
            None => println!("la box ne répond pas en UPnP"),
        }
    }
}
