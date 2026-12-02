// Exercise the original Python stdout, Rust owner projection and TypeScript
// parser together. The fixture needs the isolated macOS bootstrap and Node.
use super::*;
use std::{io::Write, path::Path, process::{Command, Stdio}};
use sha2::{Digest, Sha256};

#[test]
#[ignore = "requires Python 3.14, Node with type stripping, and the macOS Core runtime"]
fn artifact_inspection_core_frames_reach_renderer() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    for (format, project, scenario) in [
        ("aab", "macos_android_journey", "complete"),
        ("ipa", "macos_ios_journey", "complete"),
        ("aab", "macos_android_journey", "damaged"),
        ("aab", "macos_android_journey", "cancelled"),
    ] {
        let mut producer = Command::new("python3.14");
        producer.current_dir(repo).args(["-I", "-B", "tests/desktop/artifact_inspection_frames.py", format]);
        producer.arg(scenario);
        let frames = producer.output().unwrap();
        assert!(frames.status.success(), "Core fixture failed: {}", String::from_utf8_lossy(&frames.stderr));
        assert!(frames.stderr.is_empty());
        let config = std::fs::read(repo.join("tests/fixtures").join(project).join("release/mobile-release.json")).unwrap();
        let context = wire::prepare(&serde_json::json!({
            "projectId":"project-1","draftRevision":1,"baselineGeneration":1,"format":format,
            "savedConfig":{"bytes":config.len(),"sha256":format!("{:x}",Sha256::digest(config))},
            "selections":{"artifact":"1".repeat(32),"archive":null,"dsyms":null}
        })).unwrap();
        let operation = "a".repeat(32);
        let generation = "b".repeat(32);
        let mut lines = frames.stdout.split_inclusive(|b| *b == b'\n');
        let accepted = lines.next().unwrap();
        let terminal = lines.next().unwrap();
        assert!(lines.next().is_none());
        let decode = |raw: &[u8]| wire::decode(raw, &operation, &generation, &context);
        assert!(matches!(decode(accepted).unwrap(), wire::Frame::Accepted));
        assert!(decode(&terminal[..terminal.len()-1]).is_err());
        assert!(wire::decode(terminal, &generation, &operation, &context).is_err());
        let wire::Frame::Terminal(data) = decode(terminal).unwrap() else { panic!("missing terminal") };
        assert!(data.lifetime.settled());
        assert_eq!(data.outcome, if scenario == "cancelled" {wire::Outcome::Cancelled} else {wire::Outcome::Complete});
        let report = Terminal::ArtifactInspection(data);
        let mut projection = RunProjection {
            agent_build:None, agent_local_check:None, operation_id:operation, owner_generation:generation,
            context:Context::ArtifactInspection(context), phase:Phase::Running, intent_usable:false,
            outcome:Some(report.outcome()), reason:report.reason(), result:Some(report), stage:None,
        };
        assert!(projection.public().artifact().unwrap().result.is_none());
        projection.phase = Phase::Terminal;
        let status = wire::Status {schema_version:1, status_revision:2, availability:wire::Availability::Available,
            selection:Inputs::default().status(), operation:Some(projection.public().artifact().unwrap())};
        let mut renderer = Command::new("node").current_dir(repo.join("desktop"))
            .args(["--experimental-strip-types", "tests/artifact-inspection-frames.mjs", format, scenario])
            .stdin(Stdio::piped()).spawn().unwrap();
        renderer.stdin.take().unwrap().write_all(&wire::bounded_status(&status).unwrap()).unwrap();
        assert!(renderer.wait().unwrap().success());
    }
}
