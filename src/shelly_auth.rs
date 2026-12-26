//! Shelly protégés par mot de passe : s'authentifier pour lire si une mise à jour de firmware est proposée.
//! Le mot de passe ne doit jamais sortir d'ici autrement que vers l'appareil (ni journal, ni message d'erreur).

use base64::Engine;
use ring::rand::SecureRandom;
use serde_json::Value;

/// Le mot de passe configuré n'est pas celui de l'appareil.
#[derive(Debug, PartialEq)]
pub struct Refuse;

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

fn sha256(texte: &str) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, texte.as_bytes()).as_ref())
}

fn champ<'a>(defi: &'a str, nom: &str) -> Option<&'a str> {
    // shortcut: découpe aux virgules, une valeur entre guillemets contenant une virgule serait mal lue ;
    // les Shelly n'en envoient pas, écrire un vrai analyseur si un appareil le fait.
    let champs = defi.strip_prefix("Digest ")?.split(',').filter_map(|c| c.trim().split_once('='));
    champs.filter(|(k, _)| *k == nom).map(|(_, v)| v.trim_matches('"')).next()
}

/// En-tête `Authorization` répondant au défi `WWW-Authenticate` d'un Shelly Gen2+ pour un GET sur `uri` :
/// HTTP Digest (RFC 7616) en SHA-256, qop=auth, utilisateur `admin`. `None` si le défi n'a pas cette forme.
pub fn entete_digest(defi: &str, uri: &str, mot_de_passe: &str, cnonce: &str) -> Option<String> {
    if champ(defi, "algorithm")? != "SHA-256" {
        return None;
    }
    let (realm, nonce, nc) = (champ(defi, "realm")?, champ(defi, "nonce")?, "00000001");
    let ha1 = sha256(&format!("admin:{realm}:{mot_de_passe}"));
    let ha2 = sha256(&format!("GET:{uri}"));
    let reponse = sha256(&format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}"));
    Some(format!(
        "Digest username=\"admin\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", algorithm=SHA-256, \
         qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{reponse}\""
    ))
}

/// Version stable proposée, d'après `/rpc/Shelly.CheckForUpdate` (Gen2+ : objet vide s'il n'y a rien de neuf)
/// ou `/ota` (Gen1). La réponse vient de l'appareil : tout peut arriver.
pub fn version_proposee(gen2: bool, v: &Value) -> Option<String> {
    let version = if gen2 {
        v["stable"]["version"].as_str()
    } else {
        v["new_version"].as_str().filter(|_| v["has_update"] == true)
    };
    version.filter(|x| !x.is_empty()).map(String::from)
}

/// Demande à l'appareil si une mise à jour stable existe. Sans mot de passe configuré, la question est posée
/// telle quelle (un appareil protégé ne répond alors rien). `protege` : l'appareil annonce un mot de passe.
pub fn mise_a_jour(
    agent: &ureq::Agent,
    ip: &str,
    gen2: bool,
    protege: bool,
    mot_de_passe: &str,
) -> Result<Option<String>, Refuse> {
    let uri = if gen2 { "/rpc/Shelly.CheckForUpdate" } else { "/ota" };
    let url = format!("http://{ip}{uri}");
    let mut demande = agent.get(&url);
    if !gen2 && protege && !mot_de_passe.is_empty() {
        // shortcut: utilisateur Gen1 supposé « admin » ; s'il a été changé sur l'appareil, le mot de passe
        // sera refusé : ajouter alors un réglage pour le nom d'utilisateur.
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("admin:{mot_de_passe}"));
        demande = demande.set("Authorization", &format!("Basic {basic}"));
    }
    let mut reponse = demande.call();
    if let (true, false, Err(ureq::Error::Status(401, r))) = (gen2, mot_de_passe.is_empty(), &reponse) {
        let mut alea = [0u8; 8];
        if ring::rand::SystemRandom::new().fill(&mut alea).is_err() {
            return Ok(None);
        }
        let defi = r.header("WWW-Authenticate").unwrap_or("");
        let Some(entete) = entete_digest(defi, uri, mot_de_passe, &hex(&alea)) else { return Ok(None) };
        reponse = agent.get(&url).set("Authorization", &entete).call();
    }
    match reponse {
        Ok(r) => {
            let v = r.into_string().ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(Value::Null);
            Ok(version_proposee(gen2, &v))
        }
        Err(ureq::Error::Status(401, _)) if !mot_de_passe.is_empty() => Err(Refuse),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_d_un_defi_shelly() {
        // valeurs inventées ; « response » calculé à part avec sha256sum :
        // sha256(sha256("admin:shellytest-000000000000:motdepasse-invente") + ":abc123:00000001:0a1b2c3d:auth:"
        //        + sha256("GET:/rpc/Shelly.CheckForUpdate"))
        let defi = "Digest qop=\"auth\", realm=\"shellytest-000000000000\", nonce=\"abc123\", algorithm=SHA-256";
        assert_eq!(
            entete_digest(defi, "/rpc/Shelly.CheckForUpdate", "motdepasse-invente", "0a1b2c3d").unwrap(),
            "Digest username=\"admin\", realm=\"shellytest-000000000000\", nonce=\"abc123\", \
             uri=\"/rpc/Shelly.CheckForUpdate\", algorithm=SHA-256, qop=auth, nc=00000001, cnonce=\"0a1b2c3d\", \
             response=\"225b832a90078e2894566c2fa948510239846c36c0341c20852710fc28f4858a\""
        );
        assert_eq!(entete_digest("Basic realm=\"x\"", "/", "m", "c"), None);
        assert_eq!(entete_digest("Digest realm=\"x\", nonce=\"n\", algorithm=MD5", "/", "m", "c"), None);
        assert_eq!(entete_digest("Digest realm=\"x\", algorithm=SHA-256", "/", "m", "c"), None);
    }

    #[test]
    fn version_proposee_par_l_appareil() {
        let gen2 = json!({"stable": {"version": "1.4.4", "build_id": "x"}, "beta": {"version": "1.5.0-beta1"}});
        assert_eq!(version_proposee(true, &gen2), Some("1.4.4".into()));
        assert_eq!(version_proposee(true, &json!({"beta": {"version": "1.5.0-beta1"}})), None);
        assert_eq!(version_proposee(true, &json!({})), None);
        assert_eq!(version_proposee(true, &Value::Null), None);
        let gen1 = json!({"status": "idle", "has_update": true, "new_version": "v1.14.0"});
        assert_eq!(version_proposee(false, &gen1), Some("v1.14.0".into()));
        assert_eq!(version_proposee(false, &json!({"has_update": false, "new_version": "v1.14.0"})), None);
    }
}
