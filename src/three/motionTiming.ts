/** Frame-rate independent timing for decorative scene motion. */
export function motionDelta(now:number, previous:number):number {
  if(!Number.isFinite(now)||!Number.isFinite(previous))return 0;
  return Math.max(0,Math.min(0.12,(now-previous)/1000));
}
export function motionEase(rate:number, dt:number, reduced=false):number {
  return reduced?1:1-Math.exp(-Math.max(0,rate)*Math.max(0,dt));
}
/** Integrate the speed, rather than rescaling elapsed time on a mode change. */
export function createMotionPhase() {
  let phase=0, previous:number|undefined, speed=1;
  return {
    update(elapsed:number, boost:number) {
      if(!Number.isFinite(elapsed))return phase;
      const dt=previous===undefined?0:Math.max(0,Math.min(0.12,elapsed-previous));
      previous=elapsed;
      const target=1+Math.max(0,Math.min(2,Number.isFinite(boost)?boost:0))*2.4;
      speed+=(target-speed)*motionEase(5,dt);
      phase+=dt*speed;
      return phase;
    },
  };
}
