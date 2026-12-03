import * as THREE from 'three';
import type { SharedMaterials } from './threatMaterials';
import type { VisualQuality } from './adaptiveResolution';

/** Custom machined model details and lightweight atmospheric glow.
 * The shafts are a visual approximation, not a participating-media simulation.
 */
export function buildStudioDetail(materials: SharedMaterials) {
  const root = new THREE.Group();
  const transform = new THREE.Object3D();
  function radialInstances(geometry: THREE.BufferGeometry, material: THREE.Material, count: number, radius: number, y: number, angleOffset = 0) {
    const mesh = new THREE.InstancedMesh(geometry,material,count);
    for(let i=0;i<count;i++) {
      const a=angleOffset+i*Math.PI*2/count;
      transform.position.set(Math.cos(a)*radius,y,Math.sin(a)*radius);
      transform.rotation.set(0,Math.PI/2-a,0);
      transform.scale.setScalar(1);
      transform.updateMatrix();
      mesh.setMatrixAt(i,transform.matrix);
    }
    mesh.instanceMatrix.needsUpdate=true;
    root.add(mesh);
    return mesh;
  }
  const vents=radialInstances(new THREE.BoxGeometry(.045,.12,.13),materials.darkMetal,48,2.085,-2.14);
  const bolts=radialInstances(new THREE.CylinderGeometry(.042,.042,.035,6),materials.satinTitanium,16,1.91,-1.98);
  const studs=radialInstances(new THREE.BoxGeometry(.065,.018,.085),materials.accentBlue,24,1.82,-1.98,Math.PI/24);
  const glowMat = new THREE.ShaderMaterial({
    uniforms:{strength:{value:.35}},
    vertexShader:'varying vec2 vUv; void main(){vUv=uv;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.0);}',
    fragmentShader:'varying vec2 vUv; uniform float strength; void main(){float r=length(vUv-.5)*2.0;float d=(r-.69)*7.5;float a=exp(-d*d)*(1.0-smoothstep(.88,1.0,r));gl_FragColor=vec4(.18,.72,.58,a*strength);}',
    transparent:true,depthWrite:false,blending:THREE.AdditiveBlending,toneMapped:false,
  });
  const glow=new THREE.Mesh(new THREE.PlaneGeometry(6.5,6.5),glowMat);
  glow.rotation.x=-Math.PI/2;glow.position.y=-2.25;root.add(glow);
  const shaftMat=new THREE.ShaderMaterial({
    uniforms:{strength:{value:.09}},
    vertexShader:'varying float vHeight; varying vec3 vNormal; varying vec3 vView; void main(){vHeight=position.y;vec4 p=modelViewMatrix*vec4(position,1.0);vNormal=normalize(normalMatrix*normal);vView=normalize(-p.xyz);gl_Position=projectionMatrix*p;}',
    fragmentShader:'varying float vHeight; varying vec3 vNormal; varying vec3 vView; uniform float strength; void main(){float t=clamp(vHeight/1.6+.5,0.0,1.0);float edge=pow(abs(dot(normalize(vNormal),normalize(vView))),1.5);float fade=smoothstep(0.0,.15,t)*(1.0-smoothstep(.35,1.0,t));gl_FragColor=vec4(.20,.65,.53,edge*fade*strength);}',
    transparent:true,depthWrite:false,blending:THREE.AdditiveBlending,toneMapped:false,side:THREE.FrontSide,
  });
  const shafts=new THREE.Group();
  const cone=new THREE.ConeGeometry(.44,1.6,24,1,true);
  for(let i=0;i<3;i++){
    const angle=i*Math.PI*2/3+Math.PI/6;
    const beam=new THREE.Mesh(cone,shaftMat);
    beam.position.set(Math.cos(angle)*1.54,-1.16,Math.sin(angle)*1.54);
    shafts.add(beam);
  }
  root.add(shafts);
  return {root,update(elapsed:number,boost:number,quality:VisualQuality='balanced'){
    const time=Number.isFinite(elapsed)?elapsed:0;
    const intensity=Number.isFinite(boost)?Math.max(0,Math.min(1,boost)):0;
    const detailed=quality!=='economy';
    vents.visible=detailed;bolts.visible=detailed;studs.visible=detailed;
    glow.visible=detailed;shafts.visible=quality==='cinematic';
    glowMat.uniforms.strength.value=.25+.055*Math.sin(time*1.1)+.10*intensity;
    shaftMat.uniforms.strength.value=.08+.035*intensity;
  }};
}
