import * as THREE from 'three';
import type { SharedMaterials } from './threatMaterials';

/** Decorative studio stage; not a measurement or a real-time security signal. */
export function buildCinematicStage(materials: SharedMaterials) {
  const root = new THREE.Group();
  const base = new THREE.Mesh(new THREE.CylinderGeometry(2.02,2.16,0.18,64),materials.darkMetal);
  base.position.y = -2.14;
  root.add(base);
  const crown = new THREE.Mesh(new THREE.CylinderGeometry(1.99,2.02,0.045,64),materials.brushedMetal);
  crown.position.y = -2.027;
  root.add(crown);

  const light = new THREE.MeshBasicMaterial({color:0x75ddb1,transparent:true,opacity:0.65,depthWrite:false});
  const edge = new THREE.Mesh(new THREE.TorusGeometry(2.035,0.018,6,96),light);
  edge.rotation.x = Math.PI/2;
  edge.position.y = -2.045;
  root.add(edge);

  const dial = new THREE.Group();
  const ticks = new THREE.InstancedMesh(new THREE.BoxGeometry(0.018,0.025,0.11),materials.satinTitanium,48);
  const transform = new THREE.Object3D();
  for(let i=0;i<48;i++) {
    const angle = i*Math.PI*2/48;
    transform.position.set(Math.cos(angle)*2.31,-2.10,Math.sin(angle)*2.31);
    transform.rotation.set(0,Math.PI/2-angle,0);
    transform.scale.set(1,1,i%4===0?1.9:1);
    transform.updateMatrix();
    ticks.setMatrixAt(i,transform.matrix);
  }
  ticks.instanceMatrix.needsUpdate = true;
  dial.add(ticks);
  root.add(dial);

  const dustPositions = new Float32Array(72*3);
  for(let i=0;i<72;i++){
    const angle = i*2.399963229728653;
    const radius = 2.38+(i%11)*0.14;
    dustPositions[i*3] = Math.cos(angle)*radius;
    dustPositions[i*3+1] = -1.7+(i%17)*0.22;
    dustPositions[i*3+2] = Math.sin(angle)*radius;
  }
  const dustGeo = new THREE.BufferGeometry();
  dustGeo.setAttribute('position',new THREE.BufferAttribute(dustPositions,3));
  const dustMat = new THREE.PointsMaterial({color:0x92c9db,size:0.026,transparent:true,opacity:0.34,depthWrite:false});
  const dust = new THREE.Points(dustGeo,dustMat);
  root.add(dust);

  return {root, update(elapsed:number, intensity:number) {
    const time = Number.isFinite(elapsed)?elapsed:0;
    const boost = Number.isFinite(intensity)?Math.max(0,Math.min(1,intensity)):0;
    dial.rotation.y = -time*0.035;
    dust.rotation.y = time*0.045;
    dust.position.y = Math.sin(time*0.55)*0.12;
    light.opacity = 0.48+0.12*Math.sin(time*1.8)+boost*0.18;
  }};
}
