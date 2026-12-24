import { useEffect, useState } from 'react';
import { deriveVerification } from '../../shared/verificationState';
import type { ScanResult } from '../../shared/types';

export function VerificationBadge({ scan }: { scan: ScanResult }) {
  const [now, setNow] = useState(Date.now);
  useEffect(() => { const timer = window.setInterval(() => setNow(Date.now()), 30000); return () => window.clearInterval(timer); }, []);
  // A scan finished after the last tick must not look like it has a future timestamp.
  const { state } = deriveVerification({ status: scan.status, result: scan }, Math.max(now, Date.parse(scan.completedAt) || 0));
  return (
    <p role="status" className="relative z-10 mx-4 my-2 w-fit rounded-md border border-[#30404B] bg-[#111B23] px-3 py-1 text-sm text-[#F1F5F5]">
      Verification state: {state.replaceAll('-', ' ')}. Local evidence only; live folder changes are not checked.
    </p>
  );
}
