// Receives the serialized public Rust owner status in the cross-runtime test.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {parseArtifactInspectionStatus} from '../src/artifactInspectionProtocol.ts';

const status = JSON.parse(readFileSync(0, 'utf8'));
const [format, scenario] = process.argv.slice(2);
const outcome = scenario === 'cancelled' ? 'cancelled' : 'complete';
const parsed = parseArtifactInspectionStatus(status);
assert.ok(parsed);
const operation = parsed.operation;
assert.equal(operation.context.format, format);
assert.equal(operation.outcome, outcome);
if (outcome === 'complete') {
  const report = operation.result;
  assert.equal(report.artifacts[0].label, 'selected.' + format);
  assert.equal(report.checks.find(row => row.check === 'structure').status, scenario === 'damaged' ? 'fail' : 'pass');
  if (format === 'ipa') assert.equal(report.observed.bundleId, 'org.mrk.iosfixture');
  status.operation.result.artifacts[0].selectionId = '2'.repeat(32);
} else {
  assert.equal(operation.reason, 'cancelled');
  assert.equal(operation.result, null);
  status.operation.outcome = 'complete';
}
assert.equal(parseArtifactInspectionStatus(status), null);
