import test from 'node:test';
import assert from 'node:assert/strict';

test('scroll reveal observes offscreen cards and respects reduced motion', async () => {
  let callback, disconnected = 0, change;
  const preference = {matches:false,addEventListener:(_,handler)=>{change=handler;}};
  globalThis.window = {innerHeight:800,matchMedia:()=>preference,IntersectionObserver:true};
  globalThis.IntersectionObserver = class {
    constructor(handler){callback=handler;}
    observe(){}
    unobserve(node){assert.equal(node,below);}
    disconnect(){disconnected++;}
  };
  const card = top => ({getBoundingClientRect:()=>({top}),classList:{values:new Set(),add(v){this.values.add(v);},remove(v){this.values.delete(v);}}});
  const above=card(200), below=card(900);
  const root={querySelectorAll:selector=>selector==='.reveal-wait'?[below]:[above,below]};
  globalThis.document={querySelectorAll:()=>[below]};
  const {revealSections}=await import('../../dashboard/static/motion.js');
  revealSections(root);
  assert.equal(above.classList.values.size,0);
  assert.ok(below.classList.values.has('reveal-wait'));
  callback([{isIntersecting:true,target:below}]);
  assert.equal(below.classList.values.size,0);
  below.classList.add('reveal-wait'); preference.matches=true; change();
  assert.equal(below.classList.values.size,0);
  assert.equal(disconnected,1);
  revealSections(root);
  assert.equal(below.classList.values.size,0);
});
