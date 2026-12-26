//! Journal des erreurs : sans console (démarrage avec la session), les `eprintln!` et les paniques
//! seraient perdus. On branche alors la sortie d'erreur du processus sur `surveillance.log`.
use std::fs::File;
use std::path::Path;

const TAILLE_MAX: u64 = 1_000_000; // au-delà, le journal est mis de côté au démarrage

fn maintenant() -> String {
    chrono::Local::now().format(crate::FORMAT_DATE).to_string()
}

/// À appeler au tout début de `main`.
pub fn installer() {
    // Les paniques sont datées ; le message lui-même reste écrit par le crochet d'origine.
    // shortcut: les `eprintln!` ordinaires ne sont pas datés (il faudrait modifier chaque appel),
    // à reprendre si la ligne de démarrage ne suffit plus à situer un message.
    let origine = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        eprintln!("{} panique :", maintenant());
        origine(info);
    }));
    // Lancé depuis un terminal ou par un outil qui capture la sortie : on laisse les messages où ils vont.
    if erreur_absente() {
        if let Some(fichier) = ouvrir(&crate::chemin("surveillance.log")) {
            detourner(fichier);
        }
    }
    eprintln!("{} démarrage, version {}", maintenant(), crate::VERSION);
}

/// Ouvre le journal en ajout ; trop gros, il devient d'abord `<nom>.1` (l'ancien `.1` est écrasé).
fn ouvrir(journal: &Path) -> Option<File> {
    if std::fs::metadata(journal).is_ok_and(|m| m.len() > TAILLE_MAX) {
        let mut ancien = journal.as_os_str().to_owned();
        ancien.push(".1");
        let _ = std::fs::rename(journal, ancien);
    }
    File::options().create(true).append(true).open(journal).ok()
}

/// Windows : un programme sans console (`windows_subsystem = "windows"`) lancé sans redirection
/// reçoit une poignée d'erreur nulle (ou invalide) ; une console ou un tube en donnent une vraie.
#[cfg(windows)]
fn erreur_absente() -> bool {
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
    let poignee = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    poignee.is_null() || poignee as isize == -1
}

/// La bibliothèque standard relit la poignée à chaque écriture : la remplacer suffit.
#[cfg(windows)]
fn detourner(fichier: File) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
    // la poignée n'est jamais refermée : elle sert jusqu'à la fin du processus
    unsafe { SetStdHandle(STD_ERROR_HANDLE, fichier.into_raw_handle() as _) };
}

/// Unix : le descripteur 2 est fermé, ou branché sur /dev/null (cas d'un lancement par launchd).
#[cfg(unix)]
fn erreur_absente() -> bool {
    use std::os::unix::fs::MetadataExt;
    let peripherique = |chemin| std::fs::metadata(chemin).map(|m| m.rdev()).ok();
    let erreur = peripherique("/dev/fd/2");
    erreur.is_none() || erreur == peripherique("/dev/null")
}

#[cfg(unix)]
fn detourner(fichier: File) {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn dup2(ancien: i32, nouveau: i32) -> i32; // évite la crate libc pour un seul appel
    }
    unsafe { dup2(fichier.as_raw_fd(), 2) }; // le descripteur 2 survit à la fermeture de `fichier`
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn rotation_du_journal() {
        let dossier = std::env::temp_dir().join(format!("surveillance-trace-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap();
        let (journal, ancien) = (dossier.join("surveillance.log"), dossier.join("surveillance.log.1"));

        // petit journal : conservé, on écrit à la suite
        std::fs::write(&journal, "avant\n").unwrap();
        writeln!(ouvrir(&journal).unwrap(), "après").unwrap();
        assert_eq!(std::fs::read_to_string(&journal).unwrap(), "avant\naprès\n");
        assert!(!ancien.exists());

        // journal trop gros : mis de côté en écrasant l'ancien, on repart de zéro
        std::fs::write(&ancien, "périmé").unwrap();
        std::fs::write(&journal, vec![b'x'; TAILLE_MAX as usize + 1]).unwrap();
        writeln!(ouvrir(&journal).unwrap(), "neuf").unwrap();
        assert_eq!(std::fs::read_to_string(&journal).unwrap(), "neuf\n");
        assert_eq!(std::fs::metadata(&ancien).unwrap().len(), TAILLE_MAX + 1);

        std::fs::remove_dir_all(&dossier).unwrap();
    }
}
