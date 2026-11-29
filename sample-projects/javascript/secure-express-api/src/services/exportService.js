const { execFile } = require('child_process');

const ALLOWED_REPORTS = new Map([
  ['daily-summary', '/tmp/exports/daily-summary.tgz'],
  ['monthly-ledger', '/tmp/exports/monthly-ledger.tgz'],
]);

function createReportArchive(reportLabel, callback) {
  const archiveTarget = ALLOWED_REPORTS.get(reportLabel);
  if (!archiveTarget) {
    callback(new Error('Unsupported report identifier'));
    return;
  }

  execFile('tar', ['-czf', archiveTarget, '/srv/reports/daily'], { shell: false }, (error, stdout) => {
    if (error) {
      callback(error);
      return;
    }
    callback(null, stdout);
  });
}

module.exports = {
  createReportArchive,
};
