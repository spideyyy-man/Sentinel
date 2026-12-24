import { useEffect, useState } from 'react';
import { deriveVerification } from '../../shared/verificationState';
import type { ScanResult } from '../../shared/types';

export function VerificationBadge({ scan }: { scan: ScanResult }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 30000); return () => window.clearInterval(timer); }, []);
  // A scan finished after the last tick must not look like it has a future timestamp.
  const { state } = deriveVerification({ status: scan.status, result: scan }, Math.max(now, Date.parse(scan.completedAt) || 0));
  return (
    <p role="status" className="w-fit rounded-md border border-[#2C3650] bg-[#0B0E17] px-3 py-1 text-sm text-[#EEF1F8]">
      Verification state: {state.replaceAll('-', ' ')}. Local evidence only; live folder changes are not checked.
    </p>
  );
}
