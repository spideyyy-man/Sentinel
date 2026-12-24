import * as THREE from 'three';
import { createMotionPhase } from './motionTiming';
import type { VisualQuality } from './adaptiveResolution';

/**
 * Home and scanning hero: a protected core inside a shell of code fragments that a scan
 * plane sweeps through. Decorative only, never a reading of real findings.
 * All particle motion runs in the vertex shader, so a frame costs a few uniform writes.
 */
export interface HeroContainerHandle {
  root: THREE.Group;
  update: (elapsed: number, scanningBoost: number, quality?: VisualQuality) => void;
}

export const HERO_PARTICLES = 2600;

const COLOR = {
  core: 0x1b2350,
  rim: 0x9db0ff,
  mint: 0x69e0ab,
  red: 0xf07178,
  amber: 0xe5c06a,
  dim: 0x3c4a78,
};

const additive = { transparent: true, depthWrite: false, blending: THREE.AdditiveBlending } as const;

// Shared soft band that follows the scan plane.
const BAND = 'float band(float y,float scan){float d=(y-scan)*3.2;return exp(-d*d);}';

export function buildHeroContainer(): HeroContainerHandle {
  const root = new THREE.Group();
  const uniforms = {
    uTime: { value: 0 },
    uPhase: { value: 0 },
    uIntro: { value: 1 },
    uScan: { value: 0.4 },
    uBoost: { value: 0 },
    uPointScale: { value: 600 },
  };
  const color = (hex: number) => ({ value: new THREE.Color(hex) });
  const shader = (
    vertexShader: string,
    fragmentShader: string,
    extra: Record<string, THREE.IUniform> = {},
    options: Partial<THREE.ShaderMaterialParameters> = {},
  ) =>
    new THREE.ShaderMaterial({
      uniforms: { ...uniforms, ...extra },
      vertexShader,
      fragmentShader: fragmentShader.replace(/}\s*$/, '\n#include <colorspace_fragment>\n}'),
      ...additive,
      ...options,
    });

  // 1. Core: faceted crystal with a fresnel rim and the scan band running over it.
  const crystal = new THREE.Mesh(
    new THREE.IcosahedronGeometry(1.02, 1),
    shader(
      `varying vec3 vN; varying vec3 vV; varying float vY;
       void main(){vec4 w=modelMatrix*vec4(position,1.0);vY=w.y;vec4 p=viewMatrix*w;
       vV=-p.xyz;vN=normalMatrix*normal;gl_Position=projectionMatrix*p;}`,
      `uniform vec3 uCore; uniform vec3 uRim; uniform vec3 uMint; uniform float uScan; uniform float uBoost;
       varying vec3 vN; varying vec3 vV; varying float vY; ${BAND}
       void main(){vec3 face=normalize(cross(dFdx(vV),dFdy(vV)));
       float f=pow(1.0-abs(dot(face,normalize(vV))),2.2);
       float light=max(dot(face,normalize(vec3(.5,.8,.6))),0.0);
       vec3 c=uCore*(.55+.9*light)+uRim*f*(.9+.5*uBoost)+uMint*band(vY,uScan)*.7;
       gl_FragColor=vec4(c,1.0);}`,
      { uCore: color(COLOR.core), uRim: color(COLOR.rim), uMint: color(COLOR.mint) },
      { transparent: false, depthWrite: true, blending: THREE.NormalBlending },
    ),
  );
  root.add(crystal);

  const cageSource = new THREE.IcosahedronGeometry(1.42, 1);
  const cage = new THREE.LineSegments(
    new THREE.WireframeGeometry(cageSource),
    new THREE.LineBasicMaterial({ color: COLOR.rim, opacity: 0.22, ...additive }),
  );
  cageSource.dispose();
  root.add(cage);

  // 2. Code shell: deterministic golden-angle points; a few are tinted as issues the scan reveals.
  const positions = new Float32Array(HERO_PARTICLES * 3);
  const seeds = new Float32Array(HERO_PARTICLES);
  const tints = new Float32Array(HERO_PARTICLES * 3);
  const dim = new THREE.Color(COLOR.dim);
  const red = new THREE.Color(COLOR.red);
  const amber = new THREE.Color(COLOR.amber);
  for (let i = 0; i < HERO_PARTICLES; i++) {
    const y = 1 - (2 * (i + 0.5)) / HERO_PARTICLES;
    const ring = Math.sqrt(1 - y * y);
    const angle = i * 2.399963229728653;
    const seed = (i * 0.618033988749895) % 1;
    const radius = 1.95 + ((i * 7) % 13) * 0.058;
    positions.set([Math.cos(angle) * ring * radius, y * radius, Math.sin(angle) * ring * radius], i * 3);
    seeds[i] = seed;
    (i % 97 === 13 ? red : i % 71 === 29 ? amber : dim).toArray(tints, i * 3);
  }
  const shellGeometry = new THREE.BufferGeometry();
  shellGeometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  shellGeometry.setAttribute('seed', new THREE.BufferAttribute(seeds, 1));
  shellGeometry.setAttribute('tint', new THREE.BufferAttribute(tints, 3));
  const shell = new THREE.Points(
    shellGeometry,
    shader(
      `attribute float seed; attribute vec3 tint;
       uniform float uTime; uniform float uPhase; uniform float uIntro; uniform float uScan; uniform float uPointScale;
       varying vec3 vTint; varying float vLit; varying float vAlpha; ${BAND}
       void main(){
       float a=uPhase*(.07+seed*.05); float s=sin(a); float c=cos(a);
       vec3 p=vec3(c*position.x-s*position.z,position.y,s*position.x+c*position.z);
       p*=1.0+.022*sin(uTime*1.3+seed*40.0)+(1.0-uIntro)*(1.2+seed*2.4);
       vec4 w=modelMatrix*vec4(p,1.0);
       vLit=band(w.y,uScan); vTint=tint; vAlpha=uIntro*(.55+.45*seed);
       vec4 mv=viewMatrix*w; gl_Position=projectionMatrix*mv;
       float issue=step(.5,tint.r);
       gl_PointSize=uPointScale*(.016+.02*seed+.03*vLit+.022*issue)/-mv.z;}`,
      `uniform vec3 uMint; varying vec3 vTint; varying float vLit; varying float vAlpha;
       void main(){float d=length(gl_PointCoord-.5)*2.0; if(d>1.0) discard;
       float issue=step(.5,vTint.r);
       vec3 c=mix(vTint*(1.0+issue*.3),uMint,vLit*(1.0-issue)*.9)+vTint*vLit*.8;
       gl_FragColor=vec4(c,(1.0-d*d)*vAlpha);}`,
      { uMint: color(COLOR.mint) },
    ),
  );
  shell.frustumCulled = false;
  root.add(shell);

  // 3. Scan disc: a thin ring with a faint sheet, sized to the shell slice it crosses.
  const disc = new THREE.Mesh(
    new THREE.CircleGeometry(1, 96),
    shader(
      'varying vec2 vUv; void main(){vUv=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}',
      `uniform vec3 uMint; uniform float uIntro; varying vec2 vUv;
       void main(){float r=length(vUv-.5)*2.0; float e=(r-.975)*55.0;
       float a=exp(-e*e)*.9+smoothstep(.35,1.0,r)*.09;
       gl_FragColor=vec4(uMint,a*uIntro*(1.0-step(1.0,r)));}`,
      { uMint: color(COLOR.mint) },
      { side: THREE.DoubleSide },
    ),
  );
  disc.rotation.x = -Math.PI / 2;
  root.add(disc);

  // 4. Two orbits, each with a comet running along it.
  const orbit = (radius: number, hex: number, speed: number, tiltX: number, tiltZ: number) => {
    const mesh = new THREE.Mesh(
      new THREE.TorusGeometry(radius, 0.012, 6, 160),
      shader(
        'varying vec2 vUv; void main(){vUv=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}',
        `uniform vec3 uColor; uniform float uPhase; uniform float uSpeed; uniform float uIntro; varying vec2 vUv;
         void main(){float tail=fract(vUv.x-uPhase*uSpeed); float a=.12+pow(tail,9.0);
         gl_FragColor=vec4(uColor,a*uIntro);}`,
        { uColor: color(hex), uSpeed: { value: speed } },
      ),
    );
    mesh.rotation.set(tiltX, 0, tiltZ);
    root.add(mesh);
    return mesh;
  };
  const orbits = [orbit(2.85, COLOR.rim, 0.11, 1.32, 0.22), orbit(3.1, COLOR.mint, -0.07, 1.82, -0.38)];

  const size = new THREE.Vector2();
  shell.onBeforeRender = (renderer, _scene, camera) => {
    renderer.getDrawingBufferSize(size);
    // World size to pixels for this projection, so dots match at any resolution.
    uniforms.uPointScale.value = size.y * camera.projectionMatrix.elements[5] * 0.5;
  };

  const motion = createMotionPhase();
  return {
    root,
    update: (elapsed, scanningBoost, quality = 'balanced') => {
      const time = Number.isFinite(elapsed) ? elapsed : 0;
      const boost = Number.isFinite(scanningBoost) ? Math.max(0, Math.min(2, scanningBoost)) : 0;
      const phase = motion.update(time, boost);
      // elapsed stays 0 for reduced motion, which must show the finished model.
      const t = time <= 0 ? 1 : Math.min(1, time / 1.8);
      const intro = 1 - Math.pow(1 - t, 3);
      const scan = Math.sin(phase * 0.62) * 1.9;
      uniforms.uTime.value = time;
      uniforms.uPhase.value = phase;
      uniforms.uIntro.value = intro;
      uniforms.uBoost.value = boost;
      uniforms.uScan.value = root.position.y + scan * root.scale.y;
      disc.position.y = scan;
      disc.scale.setScalar(Math.sqrt(Math.max(0.2, 2.45 * 2.45 - scan * scan)));
      crystal.rotation.set(Math.sin(time * 0.3) * 0.18, phase * 0.22, 0);
      crystal.scale.setScalar((0.55 + 0.45 * intro) * (1 + Math.sin(time * 1.6) * 0.015));
      cage.rotation.set(phase * 0.05, -phase * 0.13, 0);
      orbits[0].rotation.y = Math.sin(time * 0.21) * 0.22;
      orbits[1].rotation.y = -Math.sin(time * 0.17) * 0.26;
      shellGeometry.setDrawRange(0, quality === 'economy' ? HERO_PARTICLES >> 1 : HERO_PARTICLES);
    },
  };
}
