//! Guard for an interactive start in a folder that is not a project, such as `/` or a home
//! directory. It explains the situation and offers a project folder before anything is opened.

use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};

use super::tui::sanitize::sanitize_visible_single_line;

const PROJECTS_DIR: &str = "len-projects";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Launch {
    Open(PathBuf),
    Quit,
}

/// Why `workspace` is too broad to be a project.
fn broad_folder(workspace: &Path, home: Option<&Path>) -> Option<&'static str> {
    if workspace.parent().is_none() {
        return Some("the root of the file system");
    }
    let home = home?;
    if workspace == home {
        return Some("your home directory");
    }
    home.starts_with(workspace)
        .then_some("a folder that contains home directories")
}

/// Ask where to work if `workspace` is not a project folder. Other folders open unasked.
/// `acts_live` tells whether commands and edits can work in such a folder at all.
pub(super) fn choose_folder(
    workspace: &Path,
    home: Option<&Path>,
    acts_live: bool,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<Launch> {
    let canonical = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let home = home.and_then(|home| home.canonicalize().ok());
    let Some(what) = broad_folder(&canonical, home.as_deref()) else {
        return Ok(Launch::Open(workspace.to_path_buf()));
    };
    let shown = |path: &Path| sanitize_visible_single_line(&path.display().to_string());

    writeln!(out, "Len was started in {}", shown(&canonical))?;
    writeln!(out, "This is {what}, not a project folder.\n")?;
    let projects = home.map(|home| home.join(PROJECTS_DIR));
    if let Some(projects) = &projects {
        writeln!(out, "  1. Create or open a project in {}", shown(projects))?;
    }
    if acts_live {
        writeln!(
            out,
            "  2. Continue here. Commands and edits can reach everything in it"
        )?;
    } else {
        writeln!(
            out,
            "  2. Continue here to read and chat. Commands and edits need a project"
        )?;
    }
    writeln!(out, "  3. Quit\n")?;
    loop {
        let choice = match ask(input, out, "Choose 1, 2 or 3: ")? {
            Some(choice) => choice,
            None => return Ok(Launch::Quit),
        };
        match (choice.as_str(), &projects) {
            ("1", Some(projects)) => {
                if let Some(folder) = project_folder(projects, input, out)? {
                    return Ok(Launch::Open(folder));
                }
                return Ok(Launch::Quit);
            }
            ("2", _) => return Ok(Launch::Open(workspace.to_path_buf())),
            ("3" | "q", _) => return Ok(Launch::Quit),
            _ => {}
        }
    }
}

/// `None` at end of input.
fn ask(
    input: &mut impl BufRead,
    out: &mut impl Write,
    question: &str,
) -> io::Result<Option<String>> {
    write!(out, "{question}")?;
    out.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        writeln!(out)?;
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn project_folder(
    projects: &Path,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> io::Result<Option<PathBuf>> {
    loop {
        let Some(name) = ask(input, out, "Project name: ")? else {
            return Ok(None);
        };
        if !is_project_name(&name) {
            writeln!(
                out,
                "Use one folder name without `/`, control characters or a leading `.` or `-`."
            )?;
            continue;
        }
        let folder = projects.join(&name);
        let created =
            std::fs::create_dir_all(projects).and_then(|()| match std::fs::create_dir(&folder) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && folder.is_dir() => Ok(()),
                other => other,
            });
        match created {
            Ok(()) => return Ok(Some(folder)),
            Err(e) => writeln!(out, "Cannot open {name}: {e}")?,
        }
    }
}

fn is_project_name(name: &str) -> bool {
    let mut parts = Path::new(name).components();
    matches!(
        (parts.next(), parts.next()),
        (Some(Component::Normal(only)), None) if only == name
    ) && !name.starts_with(['.', '-'])
        && !name.contains(|c: char| c.is_control() || c == '\\')
        && name.len() <= 100
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Session {
        launch: Launch,
        shown: String,
    }

    fn start(workspace: &Path, home: &Path, acts_live: bool, typed: &str) -> Session {
        let mut out = Vec::new();
        let launch = choose_folder(
            workspace,
            Some(home),
            acts_live,
            &mut typed.as_bytes(),
            &mut out,
        )
        .unwrap();
        Session {
            launch,
            shown: String::from_utf8(out).unwrap(),
        }
    }

    #[test]
    fn project_folders_open_without_a_question() {
        let home = tempfile::tempdir().unwrap();
        let project = home.path().join("code/app");
        std::fs::create_dir_all(&project).unwrap();
        let session = start(&project, home.path(), false, "");
        assert_eq!(session.launch, Launch::Open(project));
        assert_eq!(session.shown, "");
    }

    #[test]
    fn root_home_and_its_parents_are_explained_and_nothing_is_created_unasked() {
        let home = tempfile::tempdir().unwrap();
        let parent = home.path().parent().unwrap();
        for (folder, reason) in [
            (Path::new("/"), "root of the file system"),
            (home.path(), "your home directory"),
            (parent, "contains home directories"),
        ] {
            for quit in ["3\n", "", "x\n\n3\n"] {
                let session = start(folder, home.path(), false, quit);
                assert_eq!(session.launch, Launch::Quit);
                assert!(session.shown.contains(reason), "{}", session.shown);
            }
            let session = start(folder, home.path(), false, "2\n");
            assert_eq!(session.launch, Launch::Open(folder.to_path_buf()));
            assert!(session.shown.contains("read and chat"));
        }
        let live = start(home.path(), home.path(), true, "2\n");
        assert!(live.shown.contains("can reach everything"));
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_project_is_created_once_and_opened_again_later() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().canonicalize().unwrap();
        let bad = "../up\na/b\n.hidden\n-flag\n\n..\n";
        let session = start(&root, &root, false, &format!("1\n{bad}ჩემი პროექტი\n"));
        let folder = root.join("len-projects/ჩემი პროექტი");
        assert_eq!(session.launch, Launch::Open(folder.clone()));
        assert_eq!(session.shown.matches("Use one folder name").count(), 6);
        assert_eq!(
            std::fs::read_dir(root.join("len-projects"))
                .unwrap()
                .count(),
            1
        );

        std::fs::write(folder.join("kept.txt"), "kept").unwrap();
        let again = start(&root, &root, false, "1\nჩემი პროექტი\n");
        assert_eq!(again.launch, Launch::Open(folder.clone()));
        assert!(folder.join("kept.txt").exists());

        // A file in the way is reported and another name can be chosen.
        std::fs::write(root.join("len-projects/taken"), "").unwrap();
        let session = start(&root, &root, false, "1\ntaken\nfree\n");
        assert!(session.shown.contains("Cannot open taken"));
        assert_eq!(session.launch, Launch::Open(root.join("len-projects/free")));
    }
}
