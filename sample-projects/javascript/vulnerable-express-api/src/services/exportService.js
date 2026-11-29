const { exec } = require('child_process');

function createReportArchive(reportLabel, callback) {
  const command = `tar -czf /tmp/exports/${reportLabel}.tgz /srv/reports/daily`;
  exec(command, (error, stdout) => {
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
