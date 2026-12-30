// SPDX-License-Identifier: AGPL-3.0-or-later
/* ==========================================================================
   kertivo — interface web (vanilla JS, aucune dépendance externe, CSP script-src 'self').
   Routage par ancre : #/  #/certificates?q=&etat=&plateforme=&cible=&tri=&page=  #/certificate?id=&onglet=
                       #/targets  #/rules  #/renewals  #/authorities  #/acme  #/settings ; socle : #/ports, #/access,
                       #/system, #/updates, #/security, #/config, #/appbackup, #/alerts, #/audit, #/setup, #/about.
   Accès : au démarrage GET /api/v1/auth/methods → assistant de premier démarrage, connexion ou appli (socle.js) ;
   un 401 en cours de route ramène à la connexion puis à la même ancre.
   Rôles : lecture (consultation), opérateur (+ collecte), administrateur (tout le reste).
   Tout texte venu de l'API passe par des nœuds texte (h() → textContent) : jamais d'innerHTML avec des données.
   ========================================================================== */
(() => {
'use strict';

/* ------------------------------------------------------------------ administration commune (socle/socle.js) */
window.SOCLE = {
  appli: 'kertivo',
  accueil: '#/',
  marque: (grand) => `<span class="marque marque-kertivo${grand ? ' marque-lg' : ''}"><img class="logo-s" src="/logo-sombre.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><img class="logo-c" src="/logo-clair.svg" alt="" width="${grand ? 44 : 28}" height="${grand ? 44 : 28}"><span class="product">kertivo</span></span>`,
  get fonctions() {
    return [['cert', 'cnx.f_inventaire'], ['clock', 'cnx.f_alertes'], ['rule', 'cnx.f_renouvellement'], ['ca', 'cnx.f_pki']]
      .map(([i, k]) => `<svg class="ico" aria-hidden="true"><use href="#i-${i}"/></svg>${esc(t(k))}`);
  },
};

/* ------------------------------------------------------------------ état */
const K = { moi: null, types: null, vue: null, seq: 0, reglages: null };
const ETATS = ['expire', 'critique', 'echeance', 'attention', 'ok'];
const PLATEFORMES = ['vmware', 'proxmox', 'hyperv', 'xcpng', 'kvm', 'bmc', 'reseau', 'appli', 'annuaire', 'autre'];
const ICONE_PLATEFORME = { vmware: 'vmware', proxmox: 'proxmox', hyperv: 'hyperv', xcpng: 'xcpng', kvm: 'kvm', bmc: 'bmc', reseau: 'switch', appli: 'appli', annuaire: 'annuaire', autre: 'autre' };
const ICONE_SERVICE = { esxi: 'vmware', vcenter: 'vmware', proxmox_ve: 'proxmox', proxmox_bs: 'proxmox', winrm: 'hyperv', rdp: 'rdp', wac: 'hyperv', xapi: 'xcpng', libvirt: 'kvm', cockpit: 'kvm', bmc_redfish: 'bmc', switch_https: 'switch', ldaps: 'annuaire', ldap_starttls: 'annuaire', https: 'appli', smtp: 'mail' };
const IDENT_JETON = ['proxmox', 'pbs'];
const IDENT_MDP = ['vcenter', 'redfish', 'xapi'];
const PAGE = 50;

/* ------------------------------------------------------------------ DOM */
const SVGNS = 'http://www.w3.org/2000/svg';
const PROPS = new Set(['value', 'checked', 'selected', 'disabled', 'hidden', 'type', 'name', 'min', 'max', 'step', 'title', 'rows', 'htmlFor', 'id', 'required', 'readOnly', 'multiple', 'accept', 'maxLength', 'tabIndex']);
/* emplacement : un chemin Redfish n'a pas d'espace ; coupure permise après chaque « / » */
const coupable = s => h('span', null, ...String(s).split(/(?<=\/)/).flatMap((m, i) => i ? [h('wbr'), m] : [m]));

function attrs(el, a) {
  if (!a) return;
  for (const [k, v] of Object.entries(a)) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'class') el.setAttribute('class', v);
    else if (PROPS.has(k) && !(el instanceof SVGElement)) el[k] = v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
}
function ajouter(el, ...kids) {
  for (const k of kids) {
    if (k === null || k === undefined || k === false || k === true) continue;
    if (Array.isArray(k)) ajouter(el, ...k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}
function h(tag, a, ...kids) { const el = document.createElement(tag); attrs(el, a); ajouter(el, kids); return el; }
function put(el, ...kids) { el.replaceChildren(); ajouter(el, kids); return el; }
function ic(nom, cls = '') {
  const s = document.createElementNS(SVGNS, 'svg');
  s.setAttribute('class', 'ico' + (cls ? ' ' + cls : ''));
  s.setAttribute('aria-hidden', 'true');
  const u = document.createElementNS(SVGNS, 'use');
  u.setAttribute('href', '#i-' + nom);
  s.appendChild(u);
  return s;
}
function bouton(lib, { ico = null, cls = '', onclick = null, type = 'button', titre = null, disabled = false } = {}) {
  return h('button', { class: 'btn' + (cls ? ' ' + cls : ''), type, onclick, title: titre, disabled }, ico ? ic(ico) : null, lib);
}
function carte(titre, icone, corps, { actions = null, flush = false, cls = '' } = {}) {
  return h('section', { class: 'card' + (cls ? ' ' + cls : '') },
    h('div', { class: 'card-head' }, icone ? ic(icone) : null, h('h2', { class: 'card-title' }, titre), actions ? h('div', { class: 'card-actions' }, actions) : null),
    h('div', { class: 'card-body' + (flush ? ' flush' : '') }, corps));
}
function entete(titre, sous = null, actions = null) {
  return h('div', { class: 'ph' }, h('div', { class: 'ph-txt' }, h('h1', null, titre), sous ? h('div', { class: 'sub' }, sous) : null),
    actions ? h('div', { class: 'ph-actions' }, actions) : null);
}
function vide(txt, ico = 'info') { return h('div', { class: 'vide-bloc' }, ic(ico), h('span', null, txt)); }
function chargement() { return h('div', { class: 'chargement' }, h('span', { class: 'roue' }), t('commun.chargement')); }
function blocErreur(e) { return h('div', { class: 'erreur-carte', role: 'alert' }, ic('alert'), h('span', null, e && e.message ? e.message : String(e))); }
function champ(lib, entree, aide = null, { id = null } = {}) {
  const i = id || entree.id || ('c-' + Math.random().toString(36).slice(2, 9));
  entree.id = i;
  const a = aide ? h('div', { class: 'aide', id: i + '-aide' }, aide) : null;
  if (a) entree.setAttribute('aria-describedby', i + '-aide');
  return h('div', { class: 'champ' }, h('label', { for: i }, lib), entree, a);
}
function entree(a = {}) { return h('input', Object.assign({ class: 'input', type: 'text', autocomplete: 'off', spellcheck: 'false' }, a)); }
function choix(options, valeur, a = {}) {
  const s = h('select', Object.assign({ class: 'input' }, a));
  for (const [v, lib] of options) s.appendChild(h('option', { value: String(v), selected: String(v) === String(valeur) }, lib));
  return s;
}
function caseACocher(lib, coche, a = {}) {
  const i = h('input', Object.assign({ type: 'checkbox', checked: !!coche }, a));
  return { el: h('label', { class: 'case' }, i, h('span', null, lib)), input: i };
}
function mono(txt, cls = '') { return h('span', { class: 'mono' + (cls ? ' ' + cls : '') }, txt); }
const estIP = v => /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(v) || (/^[0-9a-f:]+$/i.test(v) && v.includes(':'));
const groupes2 = s => String(s || '').toUpperCase().replace(/(.{2})(?=.)/g, '$1:');
function empreinteCourte(e) { return String(e || '').slice(0, 16).toUpperCase().replace(/(.{4})(?=.)/g, '$1 '); }
function aCle(k) { return Object.prototype.hasOwnProperty.call(I18N.fr, k) && Object.prototype.hasOwnProperty.call(I18N.en, k); }
const estAdmin = () => aLeRole('admin');
const estOperateur = () => aLeRole('operator');

/* ------------------------------------------------------------------ libellés */
function libPlateforme(p) { return aCle('plat.' + p) ? t('plat.' + p) : String(p || '—'); }
function libType(ty) { return aCle('type.' + ty) ? t('type.' + ty) : String(ty || '—'); }
function libEtat(e) { return t('etat.' + (ETATS.includes(e) ? e : 'ok')); }
function pastille(e) { return h('span', { class: 'pill etat-' + (ETATS.includes(e) ? e : 'ok') }, h('span', { class: 'puce', 'aria-hidden': 'true' }), libEtat(e)); }
function libJours(j) {
  const n = Math.floor(Math.abs(j));
  if (j < 0) return t(n <= 1 ? 'jours.expire_1' : 'jours.expire_n', { n: nf(n) });
  return t(n <= 1 ? 'jours.reste_1' : 'jours.reste_n', { n: nf(n) });
}
function jours(j, e) { return h('span', { class: 'jours etat-txt-' + (ETATS.includes(e) ? e : 'ok') }, libJours(j)); }
/* message d'une clé d'erreur des moteurs (sonde.*, connecteur.<type>.*, acme.*, defi.*, autorite.*, regle.*, kv.*) */
function libErreur(cle) {
  if (!cle) return '';
  const p = String(cle).split('.');
  const essais = ['err.' + cle];
  if (p[0] === 'connecteur' && p.length >= 3) essais.push('err.connecteur.' + p[p.length - 1]);
  if (p[0] === 'acme' && p[1] && p[1].startsWith('echec_')) essais.push('err.acme.echec');
  essais.push('err.' + p[0]);
  for (const k of essais) if (aCle(k)) return t(k);
  return t('err.inconnue');
}
function libEtape(cle) { return aCle('etape.' + cle) ? t('etape.' + cle) : String(cle || ''); }
function libConstat(c) {
  const p = Object.assign({}, c.params || {});
  if (Array.isArray(p.noms)) p.noms = p.noms.join(', ');
  if (p.fin) p.fin = fmtDate(p.fin);
  if (p.debut) p.debut = fmtDate(p.debut);
  return aCle('constat.' + c.code) ? t('constat.' + c.code, p) : String(c.code);
}
function libCle(x) {
  if (!x || !x.cle) return '—';
  const c = String(x.cle);
  if (/^EC/i.test(c)) return x.taille_cle ? `ECDSA ${x.taille_cle}` : 'ECDSA';
  if (/^RSA/i.test(c)) return x.taille_cle ? `RSA ${x.taille_cle}` : 'RSA';
  return x.taille_cle ? `${c} ${x.taille_cle}` : c;
}

/* ------------------------------------------------------------------ routage */
function lireAncre() {
  const brut = (location.hash || '#/').replace(/^#\/?/, '');
  const [chemin, qs] = brut.split('?');
  return { nom: chemin.replace(/\/$/, ''), params: new URLSearchParams(qs || '') };
}
function ancre(nom, params = {}) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined) q.set(k, v);
  const s = q.toString();
  return '#/' + nom + (s ? '?' + s : '');
}
function remplacerAncre(a) { history.replaceState(null, '', location.pathname + a); }
const ECRANS = {
  '': { fn: ecranTableau, titre: 'nav.tableau' },
  certificates: { fn: ecranCertificats, titre: 'nav.certificats' },
  certificate: { fn: ecranFiche, titre: 'fiche.titre', nav: 'certificates' },
  targets: { fn: ecranCibles, titre: 'nav.cibles' },
  rules: { fn: ecranRegles, titre: 'nav.regles' },
  renewals: { fn: ecranJournal, titre: 'nav.journal' },
  authorities: { fn: ecranAutorites, titre: 'nav.autorites' },
  acme: { fn: ecranAcme, titre: 'nav.acme' },
  settings: { fn: ecranReglages, titre: 'reg.titre', role: 'admin' },
  ports: { fn: ecranPorts, titre: 'adm.ports' },
};
function marquerNav(nom) {
  $$('.sidenav .nav-item').forEach(a => {
    const r = a.dataset.route;
    a.classList.toggle('active', r === nom);
    if (r === nom) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}
async function router() {
  if (document.body.classList.contains('mode-plein')) return;
  const { nom, params } = lireAncre();
  const main = $('#main');
  if (K.vue && K.vue.detruire) { try { K.vue.detruire(); } catch (e) { console.error(e); } }
  K.vue = null;
  const jeton = ++K.seq;
  fermerNavMobile();
  const socle = SOCLE_ECRANS[nom];
  const e = ECRANS[nom];
  if (!e && !socle) { remplacerAncre('#/'); return router(); }
  marquerNav(e && e.nav ? e.nav : nom);
  if ((e && e.role && !aLeRole(e.role)) || (socle && !aLeRole(socle.role))) { remplacerAncre('#/'); return router(); }
  if (!e) {                                             // écran du socle : (conteneur, ctx)
    const node = h('div', { class: 'page socle-page' });
    const ctrl = new AbortController();
    const nettoyages = [];
    let actif = true;
    put(main, node);
    document.title = t(socle.titre) + ' — kertivo';
    K.vue = { detruire() { actif = false; ctrl.abort(); nettoyages.forEach(fn => { try { fn(); } catch (x) { console.error(x); } }); } };
    socle.fn(node, {
      params, signal: ctrl.signal, actif: () => actif, surNettoyage: fn => nettoyages.push(fn),
      intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
    });
    window.scrollTo(0, 0);
    return;
  }
  const ctrl = new AbortController();
  put(main, h('div', { class: 'page' }, chargement()));
  try {
    const v = await e.fn(params, ctrl.signal);
    if (jeton !== K.seq) { ctrl.abort(); return; }
    K.vue = { detruire() { ctrl.abort(); if (v.detruire) v.detruire(); } };
    put(main, v.node);
    document.title = (v.titre || t(e.titre)) + ' — kertivo';
    if (v.monte) v.monte();
    window.scrollTo(0, 0);
  } catch (ex) {
    if (jeton !== K.seq || estAnnulation(ex) || ex.status === 401) return;
    put(main, h('div', { class: 'page' }, entete(t(e.titre)), blocErreur(ex)));
  }
}

/* ------------------------------------------------------------------ onglets ARIA (onglet gardé dans l'ancre) */
function onglets(prefixe, liste, actif, surChoix) {
  const barre = h('div', { class: 'k-onglets', role: 'tablist', 'aria-label': t('commun.onglets') });
  const panneaux = {};
  const boutons = liste.map(([id, lib, ico]) => {
    const b = h('button', { type: 'button', role: 'tab', id: `${prefixe}-t-${id}`, 'aria-controls': `${prefixe}-p-${id}`, 'aria-selected': String(id === actif), tabIndex: id === actif ? 0 : -1, dataset: { onglet: id } }, ico ? ic(ico) : null, lib);
    panneaux[id] = h('div', { role: 'tabpanel', id: `${prefixe}-p-${id}`, 'aria-labelledby': `${prefixe}-t-${id}`, hidden: id !== actif, tabIndex: 0, class: 'k-panneau' });
    return b;
  });
  ajouter(barre, boutons);
  function choisir(id, focus) {
    boutons.forEach(b => { const on = b.dataset.onglet === id; b.setAttribute('aria-selected', String(on)); b.tabIndex = on ? 0 : -1; if (on && focus) b.focus(); });
    Object.entries(panneaux).forEach(([k, p]) => { p.hidden = k !== id; });
    surChoix(id);
  }
  barre.addEventListener('click', ev => { const b = ev.target.closest('[role=tab]'); if (b) choisir(b.dataset.onglet, false); });
  barre.addEventListener('keydown', ev => {
    const i = boutons.findIndex(b => b === document.activeElement);
    if (i < 0) return;
    let j = null;
    if (ev.key === 'ArrowRight') j = (i + 1) % boutons.length;
    else if (ev.key === 'ArrowLeft') j = (i - 1 + boutons.length) % boutons.length;
    else if (ev.key === 'Home') j = 0;
    else if (ev.key === 'End') j = boutons.length - 1;
    if (j !== null) { ev.preventDefault(); choisir(boutons[j].dataset.onglet, true); }
  });
  return { barre, panneaux };
}

/* ------------------------------------------------------------------ fenêtres */
function fenetre(titre, { large = false } = {}) { return dialogue({ titre, large }); }
function erreurForm() { return h('div', { class: 'form-erreur', role: 'alert' }); }
async function envoyer(btn, zoneErr, fn) {
  zoneErr.textContent = '';
  btn.disabled = true;
  try { return await fn(); }
  catch (e) { if (!estAnnulation(e)) zoneErr.textContent = e.message; return undefined; }
  finally { btn.disabled = false; }
}
function telechargerBlob(blob, nom) {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: nom, class: 'hors-ecran' });
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(url); a.remove(); }, 1000);
}
function nomFichier(r, defaut) {
  const m = /filename="([^"]+)"/.exec(r.headers.get('content-disposition') || '');
  return m ? m[1] : defaut;
}

/* ------------------------------------------------------------------ types et suggestions (cache) */
async function types() {
  if (!K.types) K.types = await api('/api/v1/types');
  return K.types;
}

/* ================================================================== 1. Tableau de bord (#/) */
async function ecranTableau(params, signal) {
  const [d, cibles] = await Promise.all([api('/api/v1/dashboard', { signal }), api('/api/v1/targets', { signal })]);
  majCompteurs(d, cibles);
  const seuils = d.seuils || [30, 14, 7];
  const min = Math.min(...seuils), max = Math.max(...seuils);
  const sous = { expire: t('db.k_expire_sous'), critique: t('db.k_critique_sous', { n: min }), echeance: t('db.k_echeance_sous', { n: max }), attention: t('db.k_attention_sous'), ok: t('db.k_ok_sous') };
  const tuiles = h('div', { class: 'kpi-row kpi-etats' }, ETATS.map(e => h('a', { class: 'kpi kpi-' + e, href: ancre('certificates', { etat: e }) },
    h('div', { class: 'top' }, h('span', { class: 'puce puce-' + e, 'aria-hidden': 'true' }), libEtat(e)),
    h('div', { class: 'big' + (e === 'expire' && d.etats[e] ? ' alerte' : '') }, nf(d.etats[e] || 0)),
    h('div', { class: 'sub' }, sous[e]))));

  const actions = [h('a', { class: 'btn', href: '#/certificates' }, ic('cert'), t('db.voir_tout'))];
  if (estOperateur()) actions.push(bouton(t('cible.collecter_tout'), { ico: 'refresh', onclick: ev => collecterTout(ev.currentTarget) }));
  const resume = t('db.resume', { n: nf(d.total), c: nf(cibles.length), r: nf(d.regles), a: nf(d.autorites) });
  const page = h('div', { class: 'page tableau' }, entete(t('nav.tableau'), resume, actions), tuiles);

  page.append(h('div', { class: 'grille grille-db' }, carte(t('db.calendrier'), 'calendar', calendrier(d.calendrier), { cls: 'db-cal' }),
    carte(t('db.plateformes'), 'layers', repartition(d.plateformes), { cls: 'db-plat' })));

  // 10 prochaines échéances
  const prochains = d.prochains.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, h('th', null, t('col.etat')), h('th', null, t('col.nom_cible')), h('th', { class: 'num' }, t('col.reste')), h('th', null, t('col.expire_le')))),
    h('tbody', null, d.prochains.map(x => ligneCliquable(ancre('certificate', { id: x.id }), [
      h('td', null, pastille(x.etat)),
      h('td', { class: 'td-nom' }, h('a', { href: ancre('certificate', { id: x.id }) }, x.cn || x.libelle), h('div', { class: 'faible petit' }, x.cible, ' · ', coupable(x.libelle))),
      h('td', { class: 'num' }, jours(x.jours, x.etat)),
      h('td', { class: 'nowrap' }, fmtDate(x.fin))]))))) : vide(t('db.aucune_echeance'), 'check');

  const renouvs = d.renouvellements.length ? h('ul', { class: 'liste-evts' }, d.renouvellements.map(r => h('li', null,
    pastilleRenouv(r.etat), h('span', { class: 'evt-txt' }, h('b', null, coupable(r.libelle || '—')), ' · ', r.cible || '—'),
    h('span', { class: 'faible' }, relatif(r.debut))))) : vide(t('db.aucun_renouv'), 'rule');

  const enErreur = cibles.filter(c => c.etat === 'erreur');
  const erreurs = enErreur.length ? h('ul', { class: 'liste-evts' }, enErreur.slice(0, 8).map(c => h('li', null,
    ic('alert', 'danger-txt'), h('span', { class: 'evt-txt' }, h('b', null, c.nom), h('span', { class: 'faible' }, ' · ' + c.hote + (c.port ? ':' + c.port : '')),
      h('div', { class: 'danger-txt petit' }, libErreur(c.erreur_cle))),
    h('span', { class: 'faible' }, relatif(c.derniere_collecte))))) : vide(t('db.aucune_cible_erreur'), 'check');
  const lienCibles = h('a', { class: 'btn btn-sm', href: '#/targets' }, t('db.voir_cibles'));

  const tuileSauv = h('div');
  tuileSauv.innerHTML = htmlTuileSauvegarde();                 // HTML du socle (libellés échappés)
  page.append(h('div', { class: 'grille grille-db2' },
    carte(t('db.prochaines'), 'clock', prochains, { flush: d.prochains.length > 0, actions: h('a', { class: 'btn btn-sm', href: ancre('certificates', { tri: 'jours' }) }, t('db.voir_tout')) }),
    h('div', { class: 'pile' },
      carte(t('db.cibles_erreur'), 'target', erreurs, { actions: lienCibles }),
      carte(t('db.derniers_renouv'), 'rule', renouvs, { actions: h('a', { class: 'btn btn-sm', href: '#/renewals' }, t('db.voir_journal')) }),
      tuileSauv.firstElementChild)));
  return { node: page, monte: () => remplirTuileSauvegarde($('[data-tuile-sauvegarde]', page), signal) };
}
function ligneCliquable(href, cellules) {
  const tr = h('tr', { class: 'clic' }, cellules);
  tr.addEventListener('click', ev => { if (!ev.target.closest('a, button, input, select')) location.hash = href; });
  return tr;
}
function pastilleRenouv(e) {
  const cls = e === 'ok' ? 'pill-ok' : e === 'echec' ? 'pill-danger' : 'pill-warn';
  return h('span', { class: 'pill ' + cls }, t('renouv.e_' + (['ok', 'echec', 'en_cours'].includes(e) ? e : 'en_cours')));
}
/* calendrier : nombre de certificats qui expirent dans chaque fenêtre de 30 jours des 12 prochains mois */
function calendrier(valeurs) {
  const maxi = Math.max(1, ...valeurs);
  const now = Date.now();
  const col = valeurs.map((n, i) => {
    const d1 = new Date(now + i * 30 * 86400000), d2 = new Date(now + (i + 1) * 30 * 86400000 - 86400000);
    const mois = d1.toLocaleDateString(LOCALE, { month: 'short' });
    const info = t('db.cal_info', { n: nf(n), d1: fmtDate(d1.toISOString()), d2: fmtDate(d2.toISOString()) });
    const barre = h('span', { class: 'cal-barre' + (n ? '' : ' cal-zero') + (i === 0 ? ' cal-proche' : i < 2 ? ' cal-moyen' : '') });
    barre.style.setProperty('--h', `${n ? Math.max(6, Math.round(100 * n / maxi)) : 2}%`);
    const lien = h('a', { class: 'cal-col', href: ancre('certificates', { tri: 'jours' }), title: info, 'aria-label': info },
      h('span', { class: 'cal-n' }, n ? nf(n) : ''), h('span', { class: 'cal-zone' }, barre), h('span', { class: 'cal-mois' }, mois));
    return lien;
  });
  return h('div', null, h('div', { class: 'cal', role: 'list' }, col.map(c => { c.setAttribute('role', 'listitem'); return c; })),
    h('div', { class: 'cal-leg faible petit' }, t('db.cal_legende')));
}
function repartition(par) {
  const cles = Object.keys(par).sort((a, b) => par[b].total - par[a].total);
  if (!cles.length) return vide(t('db.aucun_certificat'), 'cert');
  const maxi = Math.max(...cles.map(k => par[k].total));
  return h('ul', { class: 'repart' }, cles.map(k => {
    const p = par[k];
    const tot = h('span', { class: 'rp-ok' }), pb = h('span', { class: 'rp-pb' });
    tot.style.setProperty('--w', `${Math.round(100 * (p.total - p.probleme) / maxi)}%`);
    pb.style.setProperty('--w', `${Math.round(100 * p.probleme / maxi)}%`);
    const info = t('db.plat_info', { p: libPlateforme(k), n: nf(p.total), k: nf(p.probleme) });
    return h('li', { title: info },
      h('a', { class: 'rp-lib', href: ancre('certificates', { plateforme: k }) }, ic(ICONE_PLATEFORME[k] || 'autre'), libPlateforme(k)),
      h('span', { class: 'rp-barre', 'aria-hidden': 'true' }, pb, tot),
      h('span', { class: 'rp-n' }, nf(p.total), p.probleme ? h('span', { class: 'rp-k' }, ' · ' + t('db.plat_pb', { n: nf(p.probleme) })) : null));
  }), h('li', { class: 'rp-leg faible petit' }, h('span', { class: 'leg leg-pb' }), t('db.leg_pb'), h('span', { class: 'leg leg-ok' }), t('db.leg_ok')));
}
async function collecterTout(btn) {
  btn.disabled = true;
  toast(t('cible.collecte_lancee'));
  try {
    const r = await api('/api/v1/collect', { method: 'POST', body: {} });
    toast(t('cible.collecte_tout_ok', { ok: nf(r.ok), ko: nf(r.erreur) }), r.erreur ? true : false);
    router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
function majCompteurs(d, cibles) {
  if (d) {
    $('#nav-n-certs').textContent = d.total ? nf(d.total) : '';
    const n = (d.etats.expire || 0) + (d.etats.critique || 0);
    const al = $('#tb-alerte');
    al.hidden = !n;
    $('#tb-alerte-n').textContent = n ? nf(n) : '';
    al.title = t('tb.alerte', { n: nf(n) });
    al.setAttribute('aria-label', t('tb.alerte', { n: nf(n) }));
    al.href = ancre('certificates', { etat: d.etats.expire ? 'expire' : 'critique' });
  }
  if (cibles) {
    const ko = cibles.filter(c => c.etat === 'erreur').length;
    const el = $('#nav-n-cibles');
    el.textContent = ko ? nf(ko) : '';
    el.title = ko ? t('nav.cibles_ko', { n: nf(ko) }) : '';
  }
}
async function rafraichirCompteurs() {
  try { const [d, c] = await Promise.all([api('/api/v1/dashboard'), api('/api/v1/targets')]); majCompteurs(d, c); } catch (e) { /* hors session : ignoré */ }
}

/* ================================================================== 2. Certificats (#/certificates) */
const TRIS = ['jours', 'cn', 'cible', 'emetteur', 'plateforme'];
async function ecranCertificats(params, signal) {
  const f = { q: params.get('q') || '', etat: params.get('etat') || '', plateforme: params.get('plateforme') || '', cible: params.get('cible') || '',
    tri: params.get('tri') || 'jours', page: Math.max(0, Number(params.get('page') || 0)), absents: params.get('absents') === '1' };
  const cibles = await api('/api/v1/targets', { signal });
  const req = (limite, debut) => {
    const q = new URLSearchParams({ tri: f.tri, limite, debut });
    for (const k of ['q', 'etat', 'plateforme', 'cible']) if (f[k]) q.set(k, f[k]);
    if (f.absents) q.set('absents', 'true');
    return '/api/v1/certificates?' + q.toString();
  };
  const r = await api(req(PAGE, f.page * PAGE), { signal });
  const aller = (chg) => { location.hash = ancre('certificates', Object.assign({ q: f.q, etat: f.etat, plateforme: f.plateforme, cible: f.cible, tri: f.tri === 'jours' ? '' : f.tri, absents: f.absents ? '1' : '' }, chg)); };

  const rech = entree({ type: 'search', value: f.q, 'aria-label': t('cert.recherche'), class: 'input input-rech', id: 'cert-q' });
  const indiceRech = h('label', { class: 'indice', for: 'cert-q' }, t('cert.recherche'));
  rech.addEventListener('keydown', ev => { if (ev.key === 'Enter') aller({ q: rech.value.trim() }); });
  rech.addEventListener('input', () => rech.parentNode.classList.toggle('rempli', !!rech.value));
  const sEtat = choix([['', t('cert.tous_etats')], ...ETATS.map(e => [e, libEtat(e)])], f.etat, { 'aria-label': t('col.etat') });
  sEtat.addEventListener('change', () => aller({ etat: sEtat.value }));
  const sPlat = choix([['', t('cert.toutes_plateformes')], ...PLATEFORMES.map(p => [p, libPlateforme(p)])], f.plateforme, { 'aria-label': t('col.plateforme') });
  sPlat.addEventListener('change', () => aller({ plateforme: sPlat.value }));
  const sCible = choix([['', t('cert.toutes_cibles')], ...cibles.map(c => [c.id, c.nom])], f.cible, { 'aria-label': t('col.cible') });
  sCible.addEventListener('change', () => aller({ cible: sCible.value }));
  const cAbs = caseACocher(t('cert.absents'), f.absents);
  cAbs.input.addEventListener('change', () => aller({ absents: cAbs.input.checked ? '1' : '' }));
  const filtres = f.q || f.etat || f.plateforme || f.cible || f.absents;
  const outils = h('div', { class: 'barre-outils filtres' },
    h('div', { class: 'rech-groupe' + (f.q ? ' rempli' : '') }, ic('search'), rech, indiceRech), sEtat, sPlat, sCible, cAbs.el,
    filtres ? h('a', { class: 'btn btn-ghost btn-sm', href: '#/certificates' }, ic('x'), t('cert.effacer_filtres')) : null,
    h('span', { class: 'spacer' }),
    bouton(t('cert.export_csv'), { ico: 'csv', cls: 'btn-sm', onclick: ev => exporterCsv(ev.currentTarget, req) }));

  const colonnes = [['etat', t('col.etat'), null], ['jours', t('col.reste'), 'jours'], ['cn', t('col.nom'), 'cn'], ['cible', t('col.cible_emplacement'), 'cible'],
    ['emetteur', t('col.emetteur'), 'emetteur'], ['fin', t('col.expire_le'), 'jours'], ['cle', t('col.cle'), null], ['regle', t('col.regle'), null]];
  const sens = f.tri.startsWith('-') ? -1 : 1, triCle = f.tri.replace(/^-/, '');
  const thead = h('thead', null, h('tr', null, colonnes.map(([id, lib, tri]) => {
    if (!tri) return h('th', { scope: 'col', class: id === 'jours' ? 'num' : null }, lib);
    const actifTri = triCle === tri && id !== 'fin';
    const th = h('th', { scope: 'col', class: 'tri' + (id === 'jours' ? ' num' : ''), 'aria-sort': actifTri ? (sens > 0 ? 'ascending' : 'descending') : 'none' },
      h('button', { type: 'button', class: 'tri-btn', onclick: () => aller({ tri: actifTri && sens > 0 ? '-' + tri : tri }) }, lib, actifTri ? h('span', { class: 'sens', 'aria-hidden': 'true' }, sens > 0 ? '▲' : '▼') : null));
    return th;
  })));
  const lignes = r.elements.map(x => ligneCliquable(ancre('certificate', { id: x.id }), [
    h('td', null, pastille(x.etat), x.present ? null : h('div', { class: 'faible petit' }, t('cert.absent'))),
    h('td', { class: 'num' }, jours(x.jours, x.etat)),
    h('td', { class: 'td-nom' }, h('a', { href: ancre('certificate', { id: x.id }) }, x.cn || '—'),
      x.noms.length > 1 ? h('div', { class: 'faible petit', title: x.noms.join(', ') }, t('cert.autres_noms', { n: nf(x.noms.length - 1) })) : null),
    h('td', { class: 'td-cible', title: x.hote }, h('span', { class: 'plat-mini', title: libPlateforme(x.plateforme) }, ic(ICONE_PLATEFORME[x.plateforme] || 'autre')), ' ', h('a', { href: ancre('certificates', { cible: x.cible_id }) }, x.cible), h('div', { class: 'faible petit' }, coupable(x.libelle))),
    h('td', null, x.emetteur || '—', x.auto_signe ? h('div', { class: 'faible petit' }, t('cert.auto_signe')) : null),
    h('td', { class: 'nowrap' }, fmtDate(x.fin)),
    h('td', { class: 'nowrap' }, libCle(x)),
    h('td', null, x.regle_id ? h('span', { class: 'pill pill-ok', title: t('cert.regle_oui') }, ic('rule'), t('cert.auto')) : h('span', { class: 'faible' }, '—'))]));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-certs' }, h('caption', { class: 'sr-only' }, t('nav.certificats')), thead,
    h('tbody', null, lignes.length ? lignes : h('tr', null, h('td', { class: 'vide', colspan: String(colonnes.length) }, filtres ? t('cert.aucun_filtre') : t('cert.aucun'))))));

  const pages = Math.max(1, Math.ceil(r.total / PAGE));
  const pied = h('div', { class: 'pagination' },
    h('span', { class: 'faible' }, r.total ? t('cert.plage', { a: nf(f.page * PAGE + 1), b: nf(Math.min(r.total, (f.page + 1) * PAGE)), n: nf(r.total) }) : ''),
    h('span', { class: 'spacer' }),
    bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-sm btn-ghost', disabled: f.page <= 0, onclick: () => aller({ page: f.page - 1 || '' }) }),
    h('span', { class: 'page-n' }, t('cert.page', { p: nf(f.page + 1), n: nf(pages) })),
    bouton(t('commun.suivant'), { cls: 'btn-sm btn-ghost', disabled: f.page + 1 >= pages, onclick: () => aller({ page: f.page + 1 }) }));
  const sous = t('cert.sous', { n: nf(r.total) });
  const page = h('div', { class: 'page' }, entete(t('nav.certificats'), sous), h('section', { class: 'card' }, h('div', { class: 'card-body' }, outils), h('div', { class: 'card-body flush' }, table), h('div', { class: 'card-body' }, pied)));
  return { node: page };
}
async function exporterCsv(btn, req) {
  btn.disabled = true;
  try {
    const r = await api(req(1000, 0));
    const ent = [t('col.etat'), t('csv.jours'), t('col.nom'), t('csv.noms'), t('col.cible'), t('csv.hote'), t('col.plateforme'), t('col.emplacement'), t('col.emetteur'), t('col.expire_le'), t('col.cle'), t('csv.empreinte'), t('col.regle')];
    const cel = v => { const s = String(v === null || v === undefined ? '' : v); return /[",;\n\r]/.test(s) || /^[=+\-@\t]/.test(s) ? '"' + (/^[=+\-@\t]/.test(s) ? "'" : '') + s.replace(/"/g, '""') + '"' : s; };
    const sep = LANGUE === 'fr' ? ';' : ',';
    const lignes = r.elements.map(x => [libEtat(x.etat), Math.floor(x.jours), x.cn, x.noms.join(' '), x.cible, x.hote, libPlateforme(x.plateforme), x.libelle, x.emetteur, x.fin, libCle(x), x.empreinte, x.regle_id ? t('commun.oui') : t('commun.non')]);
    const csv = '\ufeff' + [ent, ...lignes].map(l => l.map(cel).join(sep)).join('\r\n') + '\r\n';
    telechargerBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), `kertivo-${t('csv.fichier')}-${new Date().toISOString().slice(0, 10)}.csv`);
    if (r.total > r.elements.length) toast(t('csv.tronque', { n: nf(r.elements.length), t: nf(r.total) }));
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}

/* ================================================================== Fiche d'un certificat (#/certificate?id=) */
async function ecranFiche(params, signal) {
  const id = Number(params.get('id'));
  if (!id) throw new Error(t('fiche.introuvable'));
  const [x, ty] = await Promise.all([api('/api/v1/certificates/' + id, { signal }), types()]);
  const cible = await api('/api/v1/targets/' + x.cible_id, { signal }).catch(() => null);
  const feuille = x.chaine[0] || {};
  const onglet = ['apercu', 'chaine', 'renouvellement', 'historique'].includes(params.get('onglet')) ? params.get('onglet') : 'apercu';

  const actions = [h('a', { class: 'btn', href: '/api/v1/pem/' + encodeURIComponent(x.empreinte), download: '' }, ic('download'), t('fiche.dl_pem'))];
  if (estAdmin() && x.cle_detenue) actions.push(bouton(t('fiche.dl_cle'), { ico: 'key', onclick: () => dialogueTelechargement(x.empreinte, x.cn || x.empreinte.slice(0, 16)) }));
  if (estAdmin() && x.regle) actions.push(bouton(t('fiche.renouveler'), { ico: 'play', cls: 'btn-primary', onclick: () => renouvelerMaintenant(x.regle.id, x, () => router()) }));
  else if (estAdmin()) actions.push(bouton(t('fiche.creer_regle'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueRegle(x, cible, null, ty, () => router()) }));

  const titre = h('div', { class: 'fiche-titre' }, h('h1', null, x.cn || x.libelle), pastille(x.etat), jours(x.jours, x.etat));
  const sousTitre = h('div', { class: 'fiche-sous' }, h('a', { href: ancre('certificates', { cible: x.cible_id }) }, x.cible), ' · ', x.libelle, ' · ', mono(x.hote));
  const tete = h('div', { class: 'ph' }, h('div', { class: 'ph-txt ph-pile' }, h('a', { class: 'retour', href: '#/certificates' }, ic('chev-l'), t('nav.certificats')), titre, sousTitre), h('div', { class: 'ph-actions' }, actions));

  const o = onglets('fc', [['apercu', t('fiche.o_apercu'), 'cert'], ['chaine', t('fiche.o_chaine', { n: x.chaine.length }), 'chain'],
    ['renouvellement', t('fiche.o_renouvellement'), 'rule'], ['historique', t('fiche.o_historique'), 'history']], onglet,
  id2 => remplacerAncre(ancre('certificate', { id, onglet: id2 === 'apercu' ? '' : id2 })));

  // aperçu : identité + constats
  const dl = (lignes) => h('dl', { class: 'champs champs-fiche' }, lignes.filter(Boolean).map(([k, v]) => [h('dt', null, k), h('dd', null, v)]));
  const identite = dl([
    [t('fiche.cn'), x.cn || '—'],
    [t('fiche.noms'), x.noms.length ? h('div', { class: 'noms' }, x.noms.map(n => h('span', { class: 'jeton-lu' }, n))) : '—'],
    [t('fiche.emetteur'), h('span', null, feuille.emetteur || x.emetteur || '—', feuille.auto_signe ? h('span', { class: 'pill pill-warn pill-marge' }, t('cert.auto_signe')) : null)],
    [t('fiche.sujet'), feuille.sujet || '—'],
    [t('fiche.validite'), t('fiche.du_au', { d1: fmtDateHeure(feuille.debut), d2: fmtDateHeure(x.fin) })],
    [t('fiche.cle'), libCle(x)],
    [t('fiche.signature'), feuille.signature || '—'],
    [t('fiche.usages'), feuille.usages && feuille.usages.length ? feuille.usages.join(', ') : '—'],
    [t('fiche.serie'), mono(groupes2(feuille.serie))],
    [t('fiche.empreinte'), h('span', { class: 'empreinte-ligne' }, mono(groupes2(x.empreinte), 'empreinte'), h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.copier'), 'aria-label': t('commun.copier'), onclick: () => copier(groupes2(x.empreinte)) }, ic('copy')))],
  ]);
  const emplacement = dl([
    [t('fiche.cible'), h('span', null, x.cible, ' · ', libPlateforme(x.plateforme))],
    [t('fiche.emplacement'), h('span', null, x.libelle, ' ', mono(x.emplacement, 'faible'))],
    [t('fiche.installable'), x.deployable ? t('fiche.installable_oui') : t('fiche.installable_non')],
    [t('fiche.vu'), x.present ? relatif(x.dernier_vu) : h('span', { class: 'warn-txt' }, t('fiche.plus_vu', { d: relatif(x.dernier_vu) }))],
    [t('fiche.cle_detenue'), x.cle_detenue ? t('commun.oui') : t('commun.non')],
  ]);
  const constats = x.constats.length ? h('ul', { class: 'constats' }, x.constats.map(c => h('li', { class: 'constat constat-' + c.niveau },
    ic(c.niveau === 'info' ? 'info' : 'alert'), h('span', null, h('b', null, t('niveau.' + (['critique', 'attention', 'info'].includes(c.niveau) ? c.niveau : 'info'))), ' — ', libConstat(c))))) : h('div', { class: 'resultat ok' }, ic('check'), h('span', null, t('fiche.aucun_constat')));
  ajouter(o.panneaux.apercu, h('div', { class: 'grille grille-fiche' }, carte(t('fiche.identite'), 'cert', identite), h('div', { class: 'pile' }, carte(t('fiche.constats'), 'alert', constats), carte(t('fiche.ou'), 'target', emplacement))));

  // chaîne présentée
  ajouter(o.panneaux.chaine, carte(t('fiche.chaine'), 'chain', x.chaine.length ? h('ol', { class: 'chaine' }, x.chaine.map((c, i) => h('li', { class: 'maillon' },
    h('div', { class: 'maillon-tete' }, h('span', { class: 'maillon-rang' }, i === 0 ? t('fiche.feuille') : c.auto_signe ? t('fiche.racine') : t('fiche.intermediaire')), h('b', null, c.cn || c.sujet)),
    h('div', { class: 'maillon-det' }, t('fiche.emis_par', { e: c.emetteur_cn || c.emetteur }), ' · ', t('fiche.jusqu_au', { d: fmtDate(c.fin) }), ' · ', `${c.cle || ''} ${c.taille_cle || ''}`),
    h('div', { class: 'maillon-det mono' }, groupes2(c.empreinte))))) : vide(t('fiche.chaine_vide')), {}));

  // renouvellement
  const zoneRegle = o.panneaux.renouvellement;
  ajouter(zoneRegle, panneauRegle(x, cible, ty));

  // historique
  const hist = x.historique.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, h('th', null, t('col.date')), h('th', null, t('col.origine')), h('th', null, t('col.ancienne')), h('th', null, t('col.nouvelle')))),
    h('tbody', null, x.historique.map(e => h('tr', null, h('td', null, fmtDateHeure(e.date)), h('td', null, t('origine.' + (['collecte', 'renouvellement', 'import'].includes(e.origine) ? e.origine : 'collecte'))),
      h('td', { class: 'mono petit' }, e.ancienne ? empreinteCourte(e.ancienne) : '—'), h('td', { class: 'mono petit' }, empreinteCourte(e.nouvelle))))))) : vide(t('fiche.hist_vide'));
  ajouter(o.panneaux.historique, carte(t('fiche.o_historique'), 'history', hist, { flush: x.historique.length > 0 }));

  const page = h('div', { class: 'page' }, tete, o.barre, Object.values(o.panneaux));
  return { node: page, titre: x.cn || x.libelle };
}
function descriptionRegle(g, autorites, comptes) {
  if (g.methode === 'autorite') {
    const a = autorites.find(z => z.id === g.autorite_id);
    return t('regle.par_autorite', { a: a ? a.nom : '#' + g.autorite_id });
  }
  const c = comptes.find(z => z.id === g.compte_acme_id);
  return t('regle.par_acme', { c: c ? c.nom : '#' + g.compte_acme_id, d: g.defi });
}
function panneauRegle(x, cible, ty) {
  const zone = h('div', { class: 'pile' });
  if (!x.regle) {
    ajouter(zone, carte(t('fiche.regle'), 'rule', h('div', { class: 'vide-regle' }, h('p', null, t('fiche.sans_regle')), h('p', { class: 'faible' }, x.deployable ? t('fiche.sans_regle_install') : t('fiche.sans_regle_dl')),
      estAdmin() ? bouton(t('fiche.creer_regle'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueRegle(x, cible, null, ty, () => router()) }) : null)));
  } else {
    const g = x.regle;
    const corps = h('div', null, chargement());
    Promise.all([api('/api/v1/authorities'), api('/api/v1/acme/accounts')]).then(([au, co]) => {
      put(corps, h('dl', { class: 'champs champs-fiche' },
        h('dt', null, t('regle.source')), h('dd', null, descriptionRegle(g, au, co)),
        h('dt', null, t('regle.noms')), h('dd', null, h('div', { class: 'noms' }, g.noms.map(n => h('span', { class: 'jeton-lu' }, n)))),
        h('dt', null, t('regle.type_cle')), h('dd', null, aCle('cle.' + g.type_cle) ? t('cle.' + g.type_cle) : g.type_cle),
        h('dt', null, t('regle.duree')), h('dd', null, t('regle.jours_n', { n: nf(g.duree_jours) })),
        h('dt', null, t('regle.seuil')), h('dd', null, t('regle.seuil_txt', { n: nf(g.seuil_jours) })),
        h('dt', null, t('regle.installer')), h('dd', null, g.deployer ? t('commun.oui') : t('commun.non')),
        h('dt', null, t('regle.etat')), h('dd', null, g.actif ? h('span', { class: 'pill pill-ok' }, t('commun.actif')) : h('span', { class: 'pill' }, t('commun.inactif')),
          ' ', g.echu ? h('span', { class: 'pill pill-warn' }, t('regle.echue')) : h('span', { class: 'faible' }, t('regle.pas_echue')))));
    }).catch(e => put(corps, blocErreur(e)));
    const actions = estAdmin() ? [bouton(t('commun.modifier'), { ico: 'edit', cls: 'btn-sm', onclick: () => dialogueRegle(x, cible, g, ty, () => router()) }),
      bouton(t('commun.supprimer'), { ico: 'trash', cls: 'btn-sm btn-danger', onclick: () => supprimerRegle(g, x.cn || x.libelle, () => router()) })] : null;
    ajouter(zone, carte(t('fiche.regle'), 'rule', corps, { actions }));
  }
  const renouvs = x.renouvellements.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
    h('thead', null, h('tr', null, h('th', null, t('col.date')), h('th', null, t('col.etat')), h('th', null, t('col.declencheur')), h('th', null, t('col.resultat')))),
    h('tbody', null, x.renouvellements.map(r => h('tr', null, h('td', null, fmtDateHeure(r.debut)), h('td', null, pastilleRenouv(r.etat)),
      h('td', null, t('renouv.d_' + (r.declencheur === 'auto' ? 'auto' : 'manuel')), r.auteur ? h('span', { class: 'faible' }, ' · ' + r.auteur) : null),
      h('td', null, r.etat === 'echec' ? h('span', { class: 'danger-txt' }, libErreur(r.erreur_cle)) : r.nouvelle ? mono(empreinteCourte(r.nouvelle), 'petit') : '—')))))) : vide(t('fiche.renouv_vide'));
  ajouter(zone, carte(t('fiche.derniers_renouv'), 'journal', renouvs, { flush: x.renouvellements.length > 0, actions: h('a', { class: 'btn btn-sm', href: '#/renewals' }, t('db.voir_journal')) }));
  return zone;
}

/* règle de renouvellement : création / modification (autorité interne ou ACME, défi, DNS TSIG, sujet du CSR du BMC) */
async function dialogueRegle(x, cible, g, ty, apres) {
  const [au, co] = await Promise.all([api('/api/v1/authorities'), api('/api/v1/acme/accounts')]).catch(e => { toast(e.message, true); return [null, null]; });
  if (!au) return;
  const dl = fenetre(g ? t('regle.modifier_titre') : t('regle.creer_titre'), { large: true });
  const err = erreurForm();
  const actives = au.filter(a => a.active);
  const methode = g ? g.methode : (actives.length ? 'autorite' : co.length ? 'acme' : 'autorite');
  const rM = (v, lib, aide) => h('label', { class: 'radio-carte' }, h('input', { type: 'radio', name: 'rg-m', value: v, checked: methode === v }), h('span', null, h('b', null, lib), h('span', { class: 'aide' }, aide)));
  const zMethode = h('div', { class: 'radios', role: 'radiogroup', 'aria-label': t('regle.source') }, rM('autorite', t('regle.m_autorite'), t('regle.m_autorite_aide')), rM('acme', t('regle.m_acme'), t('regle.m_acme_aide')));
  const sAut = choix(actives.length ? actives.map(a => [a.id, a.nom]) : [['', t('regle.aucune_autorite')]], g && g.autorite_id);
  const sCompte = choix(co.length ? co.map(c => [c.id, c.nom]) : [['', t('regle.aucun_compte')]], g && g.compte_acme_id);
  const sDefi = choix([['http-01', t('regle.defi_http')], ['dns-01', t('regle.defi_dns')]], g ? g.defi : 'http-01');
  const dns = (g && g.dns) || {};
  const iSrv = entree({ value: dns.serveur || '', class: 'input mono' }), iPort = entree({ type: 'number', min: 1, max: 65535, value: dns.port || 53 });
  const iZone = entree({ value: dns.zone || '', class: 'input mono' }), iCle = entree({ value: dns.cle_nom || '', class: 'input mono' });
  const sAlgo = choix(['hmac-sha256', 'hmac-sha384', 'hmac-sha512'].map(a => [a, a]), dns.algorithme || 'hmac-sha256');
  const iSecret = entree({ type: 'password', autocomplete: 'new-password', class: 'input mono' });
  const iAttente = entree({ type: 'number', min: 0, max: 600, value: dns.attente || 0 });
  const portAcme = ty.port_acme;
  const noteHttp = h('div', { class: 'note' + (portAcme ? '' : ' note-warn') }, ic(portAcme ? 'info' : 'alert'), h('span', null, portAcme ? t('regle.http_note', { p: portAcme }) : h('b', null, t('regle.http_inactif'))));
  const zDns = h('div', { class: 'form-pile sous-bloc' },
    h('div', { class: 'form-3' }, champ(t('regle.dns_serveur'), iSrv, t('regle.dns_serveur_aide')), champ(t('regle.dns_port'), iPort), champ(t('regle.dns_zone'), iZone, t('regle.dns_zone_aide'))),
    h('div', { class: 'form-3' }, champ(t('regle.dns_cle'), iCle), champ(t('regle.dns_algo'), sAlgo), champ(t('regle.dns_secret'), iSecret, g && g.dns_secret ? t('regle.dns_secret_garde') : t('regle.dns_secret_aide'))),
    h('div', { class: 'form-3' }, champ(t('regle.dns_attente'), iAttente, t('regle.dns_attente_aide'))));
  const zAcme = h('div', { class: 'form-pile' }, h('div', { class: 'form-2' }, champ(t('regle.compte'), sCompte, co.length ? null : t('regle.aucun_compte_aide')), champ(t('regle.defi'), sDefi)), noteHttp, zDns);
  const zAut = h('div', { class: 'form-pile' }, champ(t('regle.autorite'), sAut, actives.length ? t('regle.autorite_aide') : t('regle.aucune_autorite_aide')));
  const noms = entree({ value: (g ? g.noms : (x.noms.length ? x.noms : [x.cn])).filter(Boolean).join(', '), class: 'input mono' });
  const sCle = choix(ty.types_cle.map(k => [k, t('cle.' + k)]), g ? g.type_cle : 'ec256');
  const iDuree = entree({ type: 'number', min: 1, max: 397, value: g ? g.duree_jours : 90 });
  const iSeuil = entree({ type: 'number', min: 1, max: 396, value: g ? g.seuil_jours : 30 });
  const cDep = caseACocher(t('regle.installer_lib'), g ? g.deployer : x.deployable, { disabled: !x.deployable });
  const cActif = caseACocher(t('regle.actif_lib'), g ? g.actif : true);
  const bmc = cible && cible.type === 'redfish';
  const sj = (g && g.sujet) || {};
  const sujet = {};
  const zSujet = bmc ? h('details', { class: 'avance', open: Object.keys(sj).length > 0 }, h('summary', null, t('regle.sujet_titre')),
    h('p', { class: 'aide' }, t('regle.sujet_aide')),
    h('div', { class: 'form-3' }, ['pays', 'etat', 'ville', 'organisation', 'unite', 'courriel'].map(k => {
      sujet[k] = entree({ value: sj[k] || '', maxLength: k === 'pays' ? 2 : k === 'courriel' ? 128 : 64 });
      return champ(t('regle.sujet_' + k), sujet[k]);
    }))) : null;
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), g ? t('commun.enregistrer') : t('regle.creer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('p', { class: 'dlg-texte' }, t('regle.pour', { c: x.cn || x.libelle, t: x.cible })),
    h('fieldset', { class: 'groupe' }, h('legend', null, t('regle.source')), zMethode, zAut, zAcme),
    h('fieldset', { class: 'groupe' }, h('legend', null, t('regle.certificat')),
      champ(t('regle.noms'), noms, t('regle.noms_aide')),
      h('div', { class: 'form-3' }, champ(t('regle.type_cle'), sCle, bmc ? t('regle.type_cle_bmc') : null), champ(t('regle.duree'), iDuree, t('regle.duree_aide')), champ(t('regle.seuil'), iSeuil, t('regle.seuil_aide'))),
      zSujet),
    h('fieldset', { class: 'groupe' }, h('legend', null, t('regle.installation')), cDep.el, h('div', { class: 'aide' }, x.deployable ? t('regle.installer_aide') : t('regle.installer_impossible')), cActif.el),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  const maj = () => {
    const m = $('input[name=rg-m]:checked', form).value;
    zAut.hidden = m !== 'autorite'; zAcme.hidden = m !== 'acme';
    zDns.hidden = sDefi.value !== 'dns-01'; noteHttp.hidden = sDefi.value !== 'http-01';
  };
  form.addEventListener('change', maj); maj();
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const m = $('input[name=rg-m]:checked', form).value;
    const liste = noms.value.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean);
    if (!liste.length) { err.textContent = t('regle.err_noms'); noms.focus(); return; }
    const duree = Number(iDuree.value), seuil = Number(iSeuil.value);
    if (!Number.isInteger(duree) || duree < 1 || duree > 397) { err.textContent = t('regle.err_duree'); iDuree.focus(); return; }
    if (!Number.isInteger(seuil) || seuil < 1 || seuil >= Math.max(duree, 2)) { err.textContent = t('regle.err_seuil'); iSeuil.focus(); return; }
    const corps = { emplacement_id: x.id, methode: m, noms: liste, type_cle: sCle.value, duree_jours: duree, seuil_jours: seuil, deployer: cDep.input.checked, actif: cActif.input.checked };
    if (m === 'autorite') {
      if (!sAut.value) { err.textContent = t('regle.aucune_autorite_aide'); return; }
      corps.autorite_id = Number(sAut.value);
    } else {
      if (!sCompte.value) { err.textContent = t('regle.aucun_compte_aide'); return; }
      corps.compte_acme_id = Number(sCompte.value);
      corps.defi = sDefi.value;
      if (sDefi.value === 'dns-01') {
        if (!iSrv.value.trim() || !iZone.value.trim() || !iCle.value.trim()) { err.textContent = t('regle.err_dns'); return; }
        if (!estIP(iSrv.value.trim())) { err.textContent = t('regle.err_dns_ip'); iSrv.focus(); return; }
        const pdns = Number(iPort.value);
        if (!Number.isInteger(pdns) || pdns < 1 || pdns > 65535) { err.textContent = t('cible.err_port'); iPort.focus(); return; }
        corps.dns = { serveur: iSrv.value.trim(), port: Number(iPort.value) || 53, zone: iZone.value.trim(), cle_nom: iCle.value.trim(), algorithme: sAlgo.value, attente: Number(iAttente.value) || 0 };
        const tsig = iSecret.value;
        if (tsig) corps.dns.cle_secret = tsig;
        else if (!(g && g.dns_secret)) { err.textContent = t('regle.err_tsig'); iSecret.focus(); return; }
      }
    }
    if (bmc) {
      corps.sujet = {};
      for (const [k, el] of Object.entries(sujet)) if (el.value.trim()) corps.sujet[k] = el.value.trim();
      if (corps.sujet.pays && !/^[A-Z]{2}$/.test(corps.sujet.pays)) { err.textContent = t('regle.err_pays'); sujet.pays.focus(); return; }
    }
    envoyer(bt, err, async () => {
      await api(g ? '/api/v1/rules/' + g.id : '/api/v1/rules', { method: g ? 'PUT' : 'POST', body: corps });
      toast(g ? t('regle.modifiee') : t('regle.creee'));
      dl.fermer();
      apres();
    });
  });
  put(dl.el, form);
}
async function supprimerRegle(g, nom, apres) {
  if (!await confirmer(t('regle.suppr_titre'), t('regle.suppr_texte', { c: nom }), t('commun.supprimer'))) return;
  try { await api('/api/v1/rules/' + g.id, { method: 'DELETE' }); toast(t('regle.supprimee')); apres(); }
  catch (e) { toast(e.message, true); }
}
function listeEtapes(etapes) {
  return h('ol', { class: 'etapes' }, etapes.map(e => h('li', { class: 'etape etape-' + (['ok', 'info', 'attention', 'echec'].includes(e.etat) ? e.etat : 'info') },
    h('span', { class: 'etape-ico' }, ic(e.etat === 'echec' ? 'x' : e.etat === 'attention' ? 'alert' : e.etat === 'info' ? 'info' : 'check')),
    h('span', { class: 'etape-txt' }, h('b', null, libEtape(e.cle)), e.detail ? h('span', { class: 'etape-det' }, e.detail) : null),
    h('span', { class: 'faible petit' }, fmtDateHeure(e.t)))));
}
async function renouvelerMaintenant(regleId, x, apres) {
  const nom = x.cn || x.libelle;
  if (!await confirmer(t('renouv.conf_titre'), t('renouv.conf_texte', { c: nom, t: x.cible }) + (x.regle && x.regle.deployer && x.deployable ? ' ' + t('renouv.conf_install') : ''), t('renouv.lancer'))) return;
  const dl = fenetre(t('renouv.en_cours_titre', { c: nom }), { large: true });
  put(dl.el, h('div', { class: 'dlg-pad' }, chargement(), h('p', { class: 'faible' }, t('renouv.patience'))));
  try {
    const r = await api('/api/v1/rules/' + regleId + '/run', { method: 'POST', body: {} });
    const ok = r.etat === 'ok';
    put(dl.el, h('div', { class: 'dlg-pad form-pile' },
      h('div', { class: 'resultat ' + (ok ? 'ok' : 'ko'), role: ok ? 'status' : 'alert' }, ic(ok ? 'check' : 'alert'), h('span', null, ok ? (r.installe ? t('renouv.ok_installe') : t('renouv.ok_telecharger')) : h('b', null, libErreur(r.cle)), !ok && r.detail ? h('div', { class: 'petit' }, r.detail) : null)),
      listeEtapes(r.etapes || []),
      h('div', { class: 'btn-ligne' }, ok && !r.installe && r.nouvelle && estAdmin() ? bouton(t('fiche.dl_cle'), { ico: 'key', onclick: () => { dl.fermer(); dialogueTelechargement(r.nouvelle, nom); } }) : null,
        bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); apres(); } }))));
  } catch (e) {
    put(dl.el, h('div', { class: 'dlg-pad form-pile' }, blocErreur(e), h('div', { class: 'btn-ligne' }, bouton(t('commun.fermer'), { onclick: () => dl.fermer() }))));
  }
}

/* téléchargement avec la clé privée : confirmation en retapant le nom commun, mot de passe ≥ 12 caractères */
function dialogueTelechargement(empreinte, cn) {
  const dl = fenetre(t('dl.titre'));
  const err = erreurForm();
  const rF = (v, lib, aide) => h('label', { class: 'radio-carte' }, h('input', { type: 'radio', name: 'dl-f', value: v, checked: v === 'pem_cle' }), h('span', null, h('b', null, lib), h('span', { class: 'aide' }, aide)));
  const formats = h('div', { class: 'radios radios-pile', role: 'radiogroup', 'aria-label': t('dl.format') },
    rF('pem_cle', t('dl.f_pem'), t('dl.f_pem_aide')), rF('pfx', t('dl.f_pfx'), t('dl.f_pfx_aide')), rF('windows', t('dl.f_windows'), t('dl.f_windows_aide')));
  const mdp = entree({ type: 'password', autocomplete: 'new-password' });
  const aideMdp = t('dl.mdp_aide');
  const zMdp = champ(t('dl.mdp'), mdp, aideMdp);
  const conf = entree({ class: 'input mono', autocomplete: 'off' });
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit', disabled: true }, ic('download'), t('dl.telecharger'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('dl.avertissement')), ' ', t('dl.avertissement_suite'))),
    formats, zMdp,
    champ(t('dl.confirmer', { cn }), conf, t('dl.confirmer_aide')),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  const fmt = () => $('input[name=dl-f]:checked', form).value;
  const valide = () => conf.value.trim() === cn && (fmt() === 'pem_cle' || mdp.value.length >= 12);
  const maj = () => { zMdp.hidden = fmt() === 'pem_cle'; bt.disabled = !valide(); };
  form.addEventListener('input', maj); form.addEventListener('change', maj); maj();
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!valide()) return;
    envoyer(bt, err, async () => {
      const corps = { format: fmt(), confirmation: conf.value.trim() };
      if (corps.format !== 'pem_cle') corps.mot_de_passe = mdp.value;
      // compte local : mot de passe ou code TOTP redemandé (refus 401 auth.reauth puis nouvel envoi avec « reauth »)
      const r = await avecReauth(x => api('/api/v1/download/' + encodeURIComponent(empreinte),
        { method: 'POST', body: x.confirmation ? Object.assign({}, corps, { reauth: x.confirmation }) : corps, brut: true }));
      telechargerBlob(await r.blob(), nomFichier(r, 'certificat'));
      toast(t('dl.ok'));
      dl.fermer();
    });
  });
  put(dl.el, form);
  setTimeout(() => $('input[name=dl-f]:checked', form).focus(), 30);
}

/* ================================================================== 3. Cibles (#/targets) */
async function ecranCibles(params, signal) {
  const [cibles, ty] = await Promise.all([api('/api/v1/targets', { signal }), types()]);
  majCompteurs(null, cibles);
  const actions = [];
  if (estOperateur()) actions.push(bouton(t('cible.collecter_tout'), { ico: 'refresh', onclick: ev => collecterTout(ev.currentTarget) }));
  if (estAdmin()) {
    actions.push(bouton(t('cible.lot'), { ico: 'layers', onclick: () => dialogueLot(ty) }));
    actions.push(bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible(ty) }));
  }
  const etatCible = c => c.etat === 'ok' ? h('span', { class: 'pill pill-ok' }, t('cible.e_ok')) : c.etat === 'erreur' ? h('span', { class: 'pill pill-danger' }, t('cible.e_erreur')) : h('span', { class: 'pill' }, t('cible.e_jamais'));
  const lignes = cibles.map(c => h('tr', { class: c.actif ? null : 'inactive' },
    h('td', null, etatCible(c), c.actif ? null : h('div', { class: 'faible petit' }, t('commun.inactif'))),
    h('td', { class: 'td-nom' }, h('b', null, c.nom),
      h('div', { class: 'faible petit sous-cible' }, h('span', { class: 'plat-mini' }, ic(ICONE_PLATEFORME[c.plateforme] || 'autre')), ' ', libPlateforme(c.plateforme), ' · ', libType(c.type),
        c.type !== 'sonde' ? h('span', { class: 'pill pill-marge' + (c.verification === 'epingle' ? '' : ' pill-ok'), title: c.empreinte ? groupes2(c.empreinte) : '' }, ic('pin'), t(c.verification === 'epingle' ? 'cible.v_epingle' : 'cible.v_autorite')) : null)),
    h('td', { class: 'mono petit nowrap' }, c.hote + (c.port ? ':' + c.port : ''), c.sni ? h('div', { class: 'faible' }, 'SNI ' + c.sni) : null),
    h('td', null, c.derniere_collecte ? relatif(c.derniere_collecte) : '—',
      c.etat === 'erreur' ? h('div', { class: 'danger-txt petit erreur-cible', title: c.erreur || '' }, libErreur(c.erreur_cle)) : null),
    h('td', { class: 'num' }, c.nb_certificats ? h('a', { href: ancre('certificates', { cible: c.id }) }, nf(c.nb_certificats)) : '0'),
    h('td', { class: 'td-actions' }, actionsCible(c, ty))));
  const table = h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-cibles' }, h('caption', { class: 'sr-only' }, t('nav.cibles')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.nom'), t('col.adresse'), t('col.collecte')].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col', class: 'num' }, t('col.certificats')), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes)));
  const corps = cibles.length ? table : h('div', { class: 'vide-grand' }, ic('target'), h('h2', null, t('cible.vide_titre')), h('p', null, t('cible.vide_texte')),
    estAdmin() ? bouton(t('cible.ajouter'), { ico: 'plus', cls: 'btn-primary', onclick: () => assistantCible(ty) }) : null);
  const ko = cibles.filter(c => c.etat === 'erreur').length;
  const page = h('div', { class: 'page' }, entete(t('nav.cibles'), t('cible.sous', { n: nf(cibles.length), k: nf(ko) }), actions), h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, corps)));
  return { node: page };
}
function actionsCible(c, ty) {
  const z = h('div', { class: 'actions-ligne' });
  if (estOperateur()) z.appendChild(h('button', { type: 'button', class: 'btn btn-sm', title: t('cible.collecter'), 'aria-label': t('cible.collecter_de', { c: c.nom }), onclick: ev => collecterUne(ev.currentTarget, c) }, ic('refresh')));
  if (estAdmin()) {
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('cible.importer'), 'aria-label': t('cible.importer_de', { c: c.nom }), onclick: () => dialogueImport(c) }, ic('upload')));
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.modifier'), 'aria-label': t('cible.modifier_de', { c: c.nom }), onclick: () => dialogueModifierCible(c, ty) }, ic('edit')));
    z.appendChild(h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('cible.supprimer_de', { c: c.nom }), onclick: () => supprimerCible(c) }, ic('trash')));
  }
  return z;
}
async function collecterUne(btn, c) {
  btn.disabled = true;
  try {
    const r = await api(`/api/v1/collect/${c.id}`, { method: 'POST', body: {} });
    if (r.etat === 'ok') toast(t('cible.collecte_ok', { c: c.nom, v: nf(r.vus), n: nf(r.nouveaux), m: nf(r.changes) }));
    else toast(t('cible.collecte_ko', { c: c.nom, e: libErreur(r.cle) }), true);
    router();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
}
async function supprimerCible(c) {
  const texte = t('cible.suppr_texte', { c: c.nom, h: c.hote + (c.port ? ':' + c.port : ''), n: nf(c.nb_certificats) });
  if (!await confirmer(t('cible.suppr_titre'), texte, t('commun.supprimer'))) return;
  try { await api('/api/v1/targets/' + c.id, { method: 'DELETE' }); toast(t('cible.supprimee', { c: c.nom })); router(); }
  catch (e) { toast(e.message, true); }
}
function dialogueImport(c) {
  const dl = fenetre(t('cible.import_titre', { c: c.nom }));
  const err = erreurForm();
  const fichier = h('input', { type: 'file', class: 'input input-fichier', accept: '.pem,.crt,.cer,.der,.p7b,.p7c' });
  const lib = entree({ maxLength: 120 });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('upload'), t('cible.importer'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('cible.import_texte')),
    champ(t('cible.import_fichier'), fichier, t('cible.import_fichier_aide')), champ(t('cible.import_libelle'), lib, t('cible.import_libelle_aide')),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const f = fichier.files[0];
    if (!f) { err.textContent = t('cible.import_err_fichier'); return; }
    if (f.size > 1024 * 1024) { err.textContent = t('cible.import_err_taille'); return; }
    const libelle = lib.value.trim();
    if (!/^[\x20-\x7e]*$/.test(libelle)) { err.textContent = t('cible.import_err_libelle'); lib.focus(); return; }
    envoyer(bt, err, async () => {
      const r = await api(`/api/v1/targets/${c.id}/import`, { method: 'POST', corpsBrut: await f.arrayBuffer(), headers: libelle ? { 'X-Libelle': libelle } : {} });
      toast(t('cible.import_ok', { n: nf(r.vus), k: nf(r.nouveaux) }));
      dl.fermer();
      router();
    });
  });
  put(dl.el, form);
}

/* bloc « relever puis approuver » le certificat présenté par le port d'API */
function blocApprobation(lire) {
  const zone = h('div', { class: 'approbation' });
  const etat = { empreinte: null };
  const caseOk = caseACocher(t('cible.approuver'), false);
  const bt = bouton(t('cible.relever'), { ico: 'search', cls: 'btn-primary' });
  const res = h('div', { class: 'releve-res' });
  bt.addEventListener('click', async () => {
    etat.empreinte = null; caseOk.input.checked = false;
    put(res, chargement());
    bt.disabled = true;
    try {
      const f = await lire();
      etat.empreinte = f.empreinte;
      const lignes = [[t('fiche.cn'), f.cn || '—'], [t('fiche.noms'), (f.noms || []).join(', ') || '—'], [t('fiche.emetteur'), (f.emetteur || '—') + (f.auto_signe ? ' — ' + t('cert.auto_signe') : '')],
        [t('fiche.validite'), t('fiche.du_au', { d1: fmtDate(f.debut), d2: fmtDate(f.fin) })], [t('fiche.cle'), libCle(f)]];
      put(res, h('div', { class: 'releve-carte' },
        h('div', { class: 'releve-emp' }, h('span', { class: 'lbl' }, t('cible.empreinte_sha256')), h('code', { class: 'empreinte-grande' }, groupes2(f.empreinte)),
          h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => copier(groupes2(f.empreinte)) }, ic('copy'), t('commun.copier'))),
        h('dl', { class: 'champs' }, lignes.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])),
        h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('cible.approuver_avert')), ' ', t('cible.approuver_avert_suite'))),
        caseOk.el));
    } catch (e) { put(res, h('div', { class: 'resultat ko', role: 'alert' }, ic('alert'), h('span', null, e.message))); }
    finally { bt.disabled = false; }
  });
  ajouter(zone, h('div', { class: 'btn-ligne btn-ligne-g' }, bt, h('span', { class: 'aide' }, t('cible.relever_aide'))), res);
  return { el: zone, approuvee: () => (etat.empreinte && caseOk.input.checked ? etat.empreinte : null), relevee: () => !!etat.empreinte, reinitialiser: () => { etat.empreinte = null; put(res); } };
}
function champsIdentifiants(type, existe) {
  const z = { el: h('div', { class: 'form-2' }), lire: () => null };
  if (IDENT_JETON.includes(type)) {
    const a = entree({ class: 'input mono', autocomplete: 'off' }), b = entree({ type: 'password', autocomplete: 'new-password', class: 'input mono' });
    ajouter(z.el, champ(t('cible.jeton_id'), a, t('cible.jeton_id_aide')), champ(t('cible.jeton'), b, existe ? t('cible.ident_garde') : t('cible.jeton_aide')));
    z.lire = () => (a.value.trim() || b.value ? { jeton_id: a.value.trim(), jeton: b.value } : null);
    z.complet = () => !!(a.value.trim() && b.value);
  } else if (IDENT_MDP.includes(type)) {
    const a = entree({ autocomplete: 'off' }), b = entree({ type: 'password', autocomplete: 'new-password' });
    ajouter(z.el, champ(t('cible.utilisateur'), a, t('cible.utilisateur_aide_' + type)), champ(t('cible.mdp'), b, existe ? t('cible.ident_garde') : t('cible.mdp_aide')));
    z.lire = () => (a.value.trim() || b.value ? { utilisateur: a.value.trim(), mot_de_passe: b.value } : null);
    z.complet = () => !!(a.value.trim() && b.value);
  } else z.complet = () => true;
  return z;
}
/* ajout guidé : 1. service → 2. adresse (et approbation du certificat d'API) → 3. identifiants */
function assistantCible(ty) {
  const dl = fenetre(t('cible.ajout_titre'), { large: true });
  const etat = { etape: 0, sugg: null };
  const corps = h('div', { class: 'assistant' });
  const frise = h('ol', { class: 'frise' });
  const zone = h('div', { class: 'assistant-zone' });
  ajouter(corps, frise, zone);
  put(dl.el, corps);
  const ETAPES = ['cible.e_service', 'cible.e_adresse', 'cible.e_identifiants'];
  const dessinerFrise = () => put(frise, ETAPES.map((k, i) => h('li', { class: i === etat.etape ? 'cur' : i < etat.etape ? 'fait' : '', 'aria-current': i === etat.etape ? 'step' : null }, h('span', { class: 'n' }, i < etat.etape ? ic('check') : String(i + 1)), t(k))));
  const groupes = PLATEFORMES.map(p => [p, ty.suggestions.filter(s => s.plateforme === p)]).filter(([, l]) => l.length);
  function etape1() {
    etat.etape = 0; dessinerFrise();
    const grille = h('div', { class: 'services' }, groupes.map(([p, l]) => h('div', { class: 'svc-groupe' }, h('div', { class: 'svc-titre' }, ic(ICONE_PLATEFORME[p]), libPlateforme(p)),
      h('div', { class: 'svc-liste' }, l.map(s => h('button', { type: 'button', class: 'svc', onclick: () => { etat.sugg = s; etape2(); } },
        ic(ICONE_SERVICE[s.id] || 'appli'), h('span', { class: 'svc-txt' }, h('b', null, t('svc.' + s.id)), h('span', null, t('svc.' + s.id + '_d'))),
        h('span', { class: 'svc-port mono' }, String(s.port)), s.type !== 'sonde' ? h('span', { class: 'pill pill-ok svc-api' }, t('cible.par_api')) : null))))));
    const autre = h('button', { type: 'button', class: 'svc svc-autre', onclick: () => { etat.sugg = { id: 'autre', plateforme: 'autre', type: 'sonde', protocole: 'tls', port: 443 }; etape2(); } }, ic('autre'), h('span', { class: 'svc-txt' }, h('b', null, t('svc.autre')), h('span', null, t('svc.autre_d'))));
    put(zone, h('p', { class: 'wiz-lead' }, t('cible.service_lead')), grille, autre, h('div', { class: 'btn-ligne' }, bouton(t('commun.annuler'), { cls: 'btn-ghost', onclick: () => dl.fermer() })));
    setTimeout(() => { const b = $('.svc', zone); if (b) b.focus(); }, 30);
  }
  function etape2() {
    etat.etape = 1; dessinerFrise();
    const s = etat.sugg;
    const api_ = s.type !== 'sonde';
    const err = erreurForm();
    const iHote = entree({ class: 'input mono', required: true });
    const iPort = entree({ type: 'number', min: 1, max: 65535, value: s.port });
    const iNom = entree({ maxLength: 80 });
    const sPlat = choix(PLATEFORMES.map(p => [p, libPlateforme(p)]), s.plateforme);
    const sProto = choix(ty.protocoles.map(p => [p, t('proto.' + p)]), s.protocole || 'tls');
    const iSni = entree({ class: 'input mono' });
    let nomTouche = false;
    iNom.addEventListener('input', () => { nomTouche = true; });
    iHote.addEventListener('input', () => { if (!nomTouche) iNom.value = iHote.value.trim() ? `${iHote.value.trim()}${api_ ? '' : ':' + (iPort.value || s.port)}` : ''; if (appro) appro.reinitialiser(); });
    iPort.addEventListener('input', () => { if (!nomTouche && iHote.value.trim() && !api_) iNom.value = `${iHote.value.trim()}:${iPort.value}`; if (appro) appro.reinitialiser(); });
    const sVerif = choix([['epingle', t('cible.v_epingle_long')], ['autorite', t('cible.v_autorite_long')]], 'epingle');
    const taPem = h('textarea', { class: 'input mono', rows: 4 });
    const zPem = champ(t('cible.autorites_pem'), taPem, t('cible.autorites_pem_aide'));
    const lireCible = () => ({ nom: iNom.value.trim() || iHote.value.trim(), type: s.type, plateforme: sPlat.value, hote: iHote.value.trim(), port: Number(iPort.value) || null, protocole: api_ ? 'tls' : sProto.value, sni: iSni.value.trim() || null });
    const appro = api_ ? blocApprobation(() => api('/api/v1/targets/read-certificate', { method: 'POST', body: lireCible() })) : null;
    const zVerif = api_ ? h('div', { class: 'form-pile' }, champ(t('cible.verification'), sVerif, t('cible.verification_aide')), zPem) : null;
    const majVerif = () => { if (!api_) return; zPem.hidden = sVerif.value !== 'autorite'; appro.el.hidden = sVerif.value !== 'epingle'; };
    if (api_) { sVerif.addEventListener('change', majVerif); majVerif(); }
    const suivant = bouton(api_ ? t('commun.suivant') : t('cible.ajouter_collecter'), { ico: api_ ? 'chev-r' : 'check', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true },
      h('div', { class: 'svc-choisi' }, ic(ICONE_SERVICE[s.id] || 'appli'), h('b', null, t('svc.' + s.id)), h('span', { class: 'faible' }, t('svc.' + s.id + '_d'))),
      h('div', { class: 'form-3' }, champ(t('cible.hote'), iHote, t('cible.hote_aide')), champ(t('cible.port'), iPort), champ(t('cible.nom'), iNom, t('cible.nom_aide'))),
      h('details', { class: 'avance' }, h('summary', null, t('cible.avance')), h('div', { class: 'form-3' }, champ(t('col.plateforme'), sPlat), api_ ? null : champ(t('cible.protocole'), sProto, t('cible.protocole_aide')), champ(t('cible.sni'), iSni, t('cible.sni_aide')))),
      api_ ? h('fieldset', { class: 'groupe' }, h('legend', null, t('cible.connexion_api')), h('p', { class: 'aide' }, t('cible.connexion_api_aide')), zVerif, appro.el) : h('div', { class: 'note' }, ic('info'), h('span', null, t('cible.sonde_note'))),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape1 }), suivant));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      err.textContent = '';
      const c = lireCible();
      if (!c.hote) { err.textContent = t('cible.err_hote'); iHote.focus(); return; }
      if (c.port !== null && (c.port < 1 || c.port > 65535)) { err.textContent = t('cible.err_port'); iPort.focus(); return; }
      if (api_) {
        c.verification = sVerif.value;
        if (c.verification === 'epingle') {
          if (!appro.relevee()) { err.textContent = t('cible.err_relever'); return; }
          const e = appro.approuvee();
          if (!e) { err.textContent = t('cible.err_approuver'); return; }
          c.empreinte = e;
        } else {
          c.autorites_pem = taPem.value.trim() || null;
        }
        etape3(c);
      } else creer(c, suivant, err);
    });
    put(zone, form);
    setTimeout(() => iHote.focus(), 30);
  }
  function etape3(c) {
    etat.etape = 2; dessinerFrise();
    const err = erreurForm();
    const ids = champsIdentifiants(c.type, false);
    const bt = bouton(t('cible.ajouter_collecter'), { ico: 'check', cls: 'btn-primary', type: 'submit' });
    const form = h('form', { class: 'form-pile', novalidate: true },
      h('p', { class: 'wiz-lead' }, t('cible.ident_lead_' + (IDENT_JETON.includes(c.type) ? 'jeton' : 'mdp'))), ids.el,
      h('div', { class: 'note' }, ic('info'), h('span', null, t('cible.ident_note'))),
      err, h('div', { class: 'btn-ligne' }, bouton(t('commun.precedent'), { ico: 'chev-l', cls: 'btn-ghost', onclick: etape2 }), bt));
    form.addEventListener('submit', ev => {
      ev.preventDefault();
      if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; }
      creer(Object.assign({}, c, { identifiants: ids.lire() }), bt, err);
    });
    put(zone, form);
    setTimeout(() => { const i = $('input', form); if (i) i.focus(); }, 30);
  }
  async function creer(c, bt, err) {
    const cree = await envoyer(bt, err, () => api('/api/v1/targets', { method: 'POST', body: c }));
    if (!cree) return;
    put(zone, h('div', { class: 'dlg-pad' }, chargement(), h('p', { class: 'faible' }, t('cible.collecte_en_cours', { c: cree.nom }))));
    let r;
    try { r = await api(`/api/v1/collect/${cree.id}`, { method: 'POST', body: {} }); } catch (e) { r = { etat: 'erreur', detail: e.message }; }
    const ok = r.etat === 'ok';
    put(zone, h('div', { class: 'form-pile' },
      h('div', { class: 'resultat ' + (ok ? 'ok' : 'attention') }, ic(ok ? 'check' : 'alert'), h('span', null, h('b', null, t('cible.creee', { c: cree.nom })), ' ',
        ok ? t('cible.collecte_ok_court', { v: nf(r.vus) }) : t('cible.collecte_ko_court', { e: r.cle ? libErreur(r.cle) : r.detail }))),
      h('div', { class: 'btn-ligne' }, bouton(t('cible.autre'), { ico: 'plus', onclick: etape1 }),
        ok && r.vus ? h('a', { class: 'btn', href: ancre('certificates', { cible: cree.id }), onclick: () => dl.fermer() }, ic('cert'), t('cible.voir_certs')) : null,
        bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); router(); } }))));
  }
  etape1();
}
function dialogueModifierCible(c, ty) {
  const dl = fenetre(t('cible.modif_titre', { c: c.nom }), { large: true });
  const err = erreurForm();
  const api_ = c.type !== 'sonde';
  const iNom = entree({ value: c.nom, maxLength: 80 }), iHote = entree({ value: c.hote, class: 'input mono' }), iPort = entree({ type: 'number', min: 1, max: 65535, value: c.port || '' });
  const iSni = entree({ value: c.sni || '', class: 'input mono' });
  const sPlat = choix(PLATEFORMES.map(p => [p, libPlateforme(p)]), c.plateforme);
  const sProto = choix(ty.protocoles.map(p => [p, t('proto.' + p)]), c.protocole);
  const cActif = caseACocher(t('cible.actif_lib'), c.actif);
  const ids = champsIdentifiants(c.type, c.identifiants);
  const lire = () => ({ nom: iNom.value.trim(), type: c.type, plateforme: sPlat.value, hote: iHote.value.trim(), port: Number(iPort.value) || null, protocole: api_ ? 'tls' : sProto.value, sni: iSni.value.trim() || null, verification: c.verification });
  const appro = api_ && c.verification === 'epingle' ? blocApprobation(() => api('/api/v1/targets/read-certificate', { method: 'POST', body: lire() })) : null;
  const avertIdent = h('div', { class: 'note note-warn', hidden: true }, ic('alert'), h('span', null, h('b', null, t('cible.ident_effaces')), ' ', t('cible.ident_effaces_suite')));
  const confianceChange = () => api_ && c.identifiants && (iHote.value.trim() !== c.hote || (Number(iPort.value) || null) !== (c.port || null) || !!(appro && appro.approuvee()));
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'form-3' }, champ(t('cible.nom'), iNom), champ(t('cible.hote'), iHote), champ(t('cible.port'), iPort)),
    h('div', { class: 'form-3' }, champ(t('col.plateforme'), sPlat), api_ ? h('div', { class: 'champ' }, h('span', { class: 'lbl' }, t('cible.type')), h('span', { class: 'valeur' }, libType(c.type))) : champ(t('cible.protocole'), sProto), champ(t('cible.sni'), iSni)),
    cActif.el,
    api_ ? h('fieldset', { class: 'groupe' }, h('legend', null, t('cible.connexion_api')),
      c.verification === 'epingle' ? h('p', { class: 'aide' }, t('cible.empreinte_actuelle'), ' ', mono(groupes2(c.empreinte || ''), 'petit')) : h('p', { class: 'aide' }, t('cible.v_autorite_long')),
      appro ? h('div', null, h('p', { class: 'aide' }, t('cible.reapprouver')), appro.el) : null) : null,
    api_ ? h('fieldset', { class: 'groupe' }, h('legend', null, t('cible.e_identifiants')), avertIdent, ids.el) : null,
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  const majAvert = () => { avertIdent.hidden = !confianceChange(); };
  form.addEventListener('input', majAvert); form.addEventListener('change', majAvert);
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const v = lire();
    if (!v.nom || !v.hote) { err.textContent = t('cible.err_hote'); return; }
    v.actif = cActif.input.checked;
    const change = v.hote !== c.hote || (v.port || null) !== (c.port || null);
    if (appro) {
      const e = appro.approuvee();
      if (e) v.empreinte = e;
      else if (change) { err.textContent = t('cible.err_reapprouver'); return; }
      else if (appro.relevee()) { err.textContent = t('cible.err_approuver'); return; }
    }
    const i = ids.lire();
    if (i) { if (!ids.complet()) { err.textContent = t('cible.err_ident'); return; } v.identifiants = i; }
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/targets/' + c.id, { method: 'PUT', body: v });
      toast(c.identifiants && r && r.identifiants === false ? t('cible.modifiee_sans_ident', { c: v.nom }) : t('cible.modifiee', { c: v.nom }), !!(c.identifiants && r && r.identifiants === false));
      dl.fermer(); router();
    });
  });
  put(dl.el, form);
}
function dialogueLot(ty) {
  const dl = fenetre(t('cible.lot_titre'), { large: true });
  const err = erreurForm();
  const sondes = ty.suggestions.filter(s => s.type === 'sonde');
  const sSvc = choix(sondes.map(s => [s.id, `${t('svc.' + s.id)} — ${s.port}`]), 'https');
  const iPort = entree({ type: 'number', min: 1, max: 65535, value: 443 });
  const sPlat = choix(PLATEFORMES.map(p => [p, libPlateforme(p)]), 'appli');
  const ta = h('textarea', { class: 'input mono', rows: 8, spellcheck: 'false' });
  const compte = h('span', { class: 'aide' });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('plus'), t('cible.lot_creer'));
  const res = h('div');
  const hotes = () => ta.value.replace(/,/g, '\n').split('\n').map(x => x.trim()).filter(Boolean);
  ta.addEventListener('input', () => { compte.textContent = t('cible.lot_compte', { n: nf(hotes().length) }); });
  sSvc.addEventListener('change', () => { const s = sondes.find(z => z.id === sSvc.value); iPort.value = s.port; sPlat.value = s.plateforme; });
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('cible.lot_texte')),
    h('div', { class: 'form-3' }, champ(t('cible.lot_service'), sSvc), champ(t('cible.port'), iPort), champ(t('col.plateforme'), sPlat)),
    champ(t('cible.lot_hotes'), ta, t('cible.lot_hotes_aide')), compte, res,
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.fermer')), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const l = hotes();
    if (!l.length || l.length > 500) { err.textContent = t('cible.lot_err'); return; }
    const s = sondes.find(z => z.id === sSvc.value);
    envoyer(bt, err, async () => {
      const r = await api('/api/v1/targets/batch', { method: 'POST', body: { hotes: l.join('\n'), port: Number(iPort.value) || s.port, protocole: s.protocole, plateforme: sPlat.value } });
      put(res, h('div', { class: 'resultat ok' }, ic('check'), h('span', null, t('cible.lot_ok', { n: nf(r.crees) }), r.ignores.length ? h('div', { class: 'petit' }, t('cible.lot_ignores', { l: r.ignores.join(', ') })) : null)));
      ta.value = ''; compte.textContent = '';
      if (r.crees && estOperateur()) {
        ajouter(res, h('div', { class: 'btn-ligne btn-ligne-g' }, bouton(t('cible.lot_collecter', { n: nf(r.crees) }), { ico: 'refresh', onclick: async (e2) => {
          const b = e2.currentTarget; b.disabled = true;
          let ok = 0, ko = 0;
          for (const i of r.ids) { try { const x = await api(`/api/v1/collect/${i}`, { method: 'POST', body: {} }); if (x.etat === 'ok') ok++; else ko++; } catch (e) { ko++; } }
          toast(t('cible.collecte_tout_ok', { ok: nf(ok), ko: nf(ko) }), ko > 0);
          dl.fermer(); router();
        } })));
      }
    });
  });
  put(dl.el, form);
}

/* ================================================================== 4. Règles (#/rules) et journal (#/renewals) */
async function ecranRegles(params, signal) {
  const [regles, au, co, ty] = await Promise.all([api('/api/v1/rules', { signal }), api('/api/v1/authorities', { signal }), api('/api/v1/acme/accounts', { signal }), types()]);
  const lignes = regles.map(g => h('tr', null,
    h('td', null, g.actif ? h('span', { class: 'pill pill-ok' }, t('commun.actif')) : h('span', { class: 'pill' }, t('commun.inactif'))),
    h('td', { class: 'td-nom' }, h('a', { href: ancre('certificate', { id: g.emplacement_id, onglet: 'renouvellement' }) }, g.noms[0] || g.libelle), h('div', { class: 'faible petit' }, g.cible, ' · ', coupable(g.libelle))),
    h('td', null, descriptionRegle(g, au, co)),
    h('td', { class: 'petit' }, g.noms.length > 1 ? t('regle.n_noms', { n: nf(g.noms.length) }) : g.noms[0]),
    h('td', null, t('regle.cycle', { d: nf(g.duree_jours), s: nf(g.seuil_jours) })),
    h('td', null, g.deployer ? t('regle.par_api') : t('regle.a_telecharger')),
    h('td', null, g.echu ? h('span', { class: 'pill pill-warn' }, t('regle.echue')) : h('span', { class: 'faible petit' }, t('regle.pas_echue'))),
    h('td', { class: 'td-actions' }, estAdmin() ? h('div', { class: 'actions-ligne' },
      h('button', { type: 'button', class: 'btn btn-sm', onclick: async () => { try { const x = await api('/api/v1/certificates/' + g.emplacement_id); renouvelerMaintenant(g.id, x, () => router()); } catch (e) { toast(e.message, true); } } }, ic('play'), t('regle.executer')),
      h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.modifier'), 'aria-label': t('commun.modifier'), onclick: async () => { try { const x = await api('/api/v1/certificates/' + g.emplacement_id); const c = await api('/api/v1/targets/' + x.cible_id); dialogueRegle(x, c, x.regle, ty, () => router()); } catch (e) { toast(e.message, true); } } }, ic('edit')),
      h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('commun.supprimer'), onclick: () => supprimerRegle(g, (g.noms[0] || g.libelle) + ' — ' + g.cible, () => router()) }, ic('trash'))) : null)));
  const table = regles.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('caption', { class: 'sr-only' }, t('nav.regles')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.certificat'), t('regle.source'), t('regle.noms'), t('regle.cycle_col'), t('regle.installation'), t('regle.echeance')].map(x => h('th', { scope: 'col' }, x)), h('th', { scope: 'col' }, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, lignes))) : h('div', { class: 'vide-grand' }, ic('rule'), h('h2', null, t('regle.vide_titre')), h('p', null, t('regle.vide_texte')), h('a', { class: 'btn btn-primary', href: '#/certificates' }, ic('cert'), t('regle.vide_action')));
  const auto = K.reglages || await api('/api/v1/settings', { signal }).catch(() => null);
  const note = auto && !auto.renouvellement_auto ? h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('regle.auto_off')), ' ', estAdmin() ? h('a', { href: '#/settings' }, t('regle.auto_off_lien')) : null)) : null;
  return { node: h('div', { class: 'page' }, entete(t('nav.regles'), t('regle.sous', { n: nf(regles.length), e: nf(regles.filter(g => g.echu).length) })), note, h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, table))) };
}
async function ecranJournal(params, signal) {
  const rs = await api('/api/v1/renewals?limite=200', { signal });
  const lignes = [];
  rs.forEach(r => {
    const det = h('tr', { class: 'det', hidden: true }, h('td', { colspan: '7' }, listeEtapes(r.etapes || []), r.erreur ? h('div', { class: 'petit faible' }, t('renouv.detail'), ' ', r.erreur) : null));
    const b = h('button', { type: 'button', class: 'btn btn-sm btn-ghost depli', 'aria-expanded': 'false', 'aria-label': t('renouv.voir_etapes'), title: t('renouv.voir_etapes') }, ic('chev-r'));
    b.addEventListener('click', () => { const o = det.hidden; det.hidden = !o; b.setAttribute('aria-expanded', String(o)); b.classList.toggle('ouvert', o); });
    lignes.push(h('tr', null, h('td', null, b), h('td', null, fmtDateHeure(r.debut), h('div', { class: 'faible petit' }, r.fin ? t('renouv.duree', { s: nf(Math.max(0, Math.round(r.fin - r.debut))) }) : '')),
      h('td', null, pastilleRenouv(r.etat)),
      h('td', { class: 'td-nom' }, r.emplacement_id ? h('a', { href: ancre('certificate', { id: r.emplacement_id, onglet: 'renouvellement' }) }, coupable(r.libelle || '—')) : coupable(r.libelle || '—'), h('div', { class: 'faible petit' }, r.cible || '')),
      h('td', null, t('renouv.d_' + (r.declencheur === 'auto' ? 'auto' : 'manuel')), r.auteur ? h('div', { class: 'faible petit' }, r.auteur) : null),
      h('td', null, t('renouv.n_etapes', { n: nf((r.etapes || []).length) })),
      h('td', null, r.etat === 'echec' ? h('span', { class: 'danger-txt' }, libErreur(r.erreur_cle)) : r.nouvelle ? mono(empreinteCourte(r.nouvelle), 'petit') : '—')), det);
  });
  const table = rs.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl tbl-journal' }, h('caption', { class: 'sr-only' }, t('nav.journal')),
    h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr-only' }, t('renouv.voir_etapes'))), [t('col.date'), t('col.etat'), t('col.certificat'), t('col.declencheur'), t('renouv.etapes'), t('col.resultat')].map(x => h('th', { scope: 'col' }, x)))),
    h('tbody', null, lignes))) : h('div', { class: 'vide-grand' }, ic('journal'), h('h2', null, t('renouv.vide_titre')), h('p', null, t('renouv.vide_texte')));
  return { node: h('div', { class: 'page' }, entete(t('nav.journal'), t('renouv.sous', { n: nf(rs.length), k: nf(rs.filter(r => r.etat === 'echec').length) })), h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, table))) };
}

/* ================================================================== 5. PKI : autorités internes (#/authorities) */
async function ecranAutorites(params, signal) {
  const [au, ty] = await Promise.all([api('/api/v1/authorities', { signal }), types()]);
  const actions = estAdmin() ? [bouton(t('pki.creer'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueAutorite(ty) })] : null;
  const cartes = au.map(a => {
    const racine = location.origin + `/pki/${a.id}/ca.crt`, crl = location.origin + `/pki/${a.id}/crl`;
    const lienPublic = (lib, url) => h('div', { class: 'lien-public' }, h('span', { class: 'lbl' }, lib), h('a', { href: url, class: 'mono petit' }, url),
      h('button', { type: 'button', class: 'btn btn-sm btn-ghost', title: t('commun.copier'), 'aria-label': t('commun.copier') + ' — ' + lib, onclick: () => copier(url) }, ic('copy')));
    const corps = h('div', { class: 'pki-corps' },
      h('dl', { class: 'champs' },
        h('dt', null, t('fiche.cn')), h('dd', null, a.fiche.cn),
        h('dt', null, t('fiche.validite')), h('dd', null, t('fiche.du_au', { d1: fmtDate(a.fiche.debut), d2: fmtDate(a.fiche.fin) })),
        h('dt', null, t('fiche.cle')), h('dd', null, libCle(a.fiche)),
        h('dt', null, t('fiche.empreinte')), h('dd', null, mono(groupes2(a.fiche.empreinte), 'petit')),
        h('dt', null, t('pki.noms_permis')), h('dd', null, a.noms_permis ? h('div', { class: 'noms' }, a.noms_permis.map(n => h('span', { class: 'jeton-lu' }, n))) : t('pki.sans_limite')),
        h('dt', null, t('pki.emis')), h('dd', null, t('pki.emis_txt', { n: nf(a.emis), r: nf(a.revoques) }))),
      h('div', { class: 'liens-publics' }, h('div', { class: 'aide' }, t('pki.publics')), lienPublic(t('pki.racine'), racine), lienPublic(t('pki.crl'), crl)));
    const act = [];
    if (estAdmin()) {
      if (a.active) act.push(bouton(t('pki.emettre'), { ico: 'cert', cls: 'btn-sm btn-primary', onclick: () => dialogueEmission(a, ty) }));
      act.push(bouton(t('pki.emis_voir'), { ico: 'journal', cls: 'btn-sm', onclick: () => dialogueEmis(a) }));
      act.push(bouton(a.active ? t('pki.desactiver') : t('pki.activer'), { cls: 'btn-sm btn-ghost', onclick: () => basculerAutorite(a) }));
    } else act.push(bouton(t('pki.emis_voir'), { ico: 'journal', cls: 'btn-sm', onclick: () => dialogueEmis(a) }));
    return h('section', { class: 'card pki-carte' + (a.active ? '' : ' inactive') },
      h('div', { class: 'card-head' }, ic('ca', 'ico-magenta'), h('h2', { class: 'card-title' }, a.nom), a.active ? h('span', { class: 'pill pill-ok' }, t('commun.active')) : h('span', { class: 'pill' }, t('commun.desactivee'))),
      h('div', { class: 'card-body' }, corps, h('div', { class: 'btn-ligne btn-ligne-g pki-actions' }, act)));
  });
  const contenu = au.length ? h('div', { class: 'grille grille-pki' }, cartes) : h('section', { class: 'card' }, h('div', { class: 'vide-grand' }, ic('ca'), h('h2', null, t('pki.vide_titre')), h('p', null, t('pki.vide_texte')),
    estAdmin() ? bouton(t('pki.creer'), { ico: 'plus', cls: 'btn-primary', onclick: () => dialogueAutorite(ty) }) : null));
  return { node: h('div', { class: 'page' }, entete(t('nav.autorites'), t('pki.sous'), actions), contenu) };
}
function dialogueAutorite(ty) {
  const dl = fenetre(t('pki.creer_titre'));
  const err = erreurForm();
  const iNom = entree({ maxLength: 80 }), iCn = entree({ maxLength: 64 }), iOrg = entree({ maxLength: 64 });
  const sCle = choix(ty.types_cle.map(k => [k, t('cle.' + k)]), 'ec384');
  const iAns = entree({ type: 'number', min: 1, max: 25, value: 10 });
  const iPermis = h('textarea', { class: 'input mono', rows: 2, spellcheck: 'false', placeholder: 'example.org, 192.0.2.0/24' });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('pki.creer'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('pki.creer_texte')),
    champ(t('pki.nom'), iNom, t('pki.nom_aide')), champ(t('fiche.cn'), iCn, t('pki.cn_aide')), champ(t('pki.organisation'), iOrg),
    h('div', { class: 'form-2' }, champ(t('regle.type_cle'), sCle), champ(t('pki.annees'), iAns, t('pki.annees_aide'))),
    champ(t('pki.noms_permis'), iPermis, t('pki.noms_permis_aide')),
    h('div', { class: 'note' }, ic('info'), h('span', null, t('pki.cle_note'))),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!iNom.value.trim() || !iCn.value.trim()) { err.textContent = t('pki.err_nom'); return; }
    envoyer(bt, err, async () => {
      await api('/api/v1/authorities', { method: 'POST', body: { nom: iNom.value.trim(), cn: iCn.value.trim(), organisation: iOrg.value.trim(), type_cle: sCle.value, annees: Number(iAns.value) || 10, noms_permis: iPermis.value.split(/[\s,;]+/).filter(Boolean) } });
      toast(t('pki.creee', { a: iNom.value.trim() })); dl.fermer(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => iNom.focus(), 30);
}
async function basculerAutorite(a) {
  if (a.active && !await confirmer(t('pki.desact_titre'), t('pki.desact_texte', { a: a.nom }), t('pki.desactiver'))) return;
  try { await api('/api/v1/authorities/' + a.id, { method: 'PATCH', body: { active: !a.active } }); router(); } catch (e) { toast(e.message, true); }
}
function dialogueEmission(a, ty) {
  const dl = fenetre(t('pki.emettre_titre', { a: a.nom }), { large: true });
  const err = erreurForm();
  const rS = (v, lib) => h('label', { class: 'radio-carte' }, h('input', { type: 'radio', name: 'em-s', value: v, checked: v === 'noms' }), h('span', null, h('b', null, lib)));
  const iNoms = h('textarea', { class: 'input mono', rows: 3, spellcheck: 'false' });
  const iCsr = h('textarea', { class: 'input mono', rows: 6, spellcheck: 'false' });
  const sCle = choix(ty.types_cle.map(k => [k, t('cle.' + k)]), 'ec256');
  const iDuree = entree({ type: 'number', min: 1, max: 397, value: 90 });
  const cClient = caseACocher(t('pki.client'), false);
  const zNoms = h('div', { class: 'form-pile' }, champ(t('regle.noms'), iNoms, t('pki.noms_aide')), champ(t('regle.type_cle'), sCle));
  const zCsr = champ(t('pki.csr'), iCsr, t('pki.csr_aide'));
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('cert'), t('pki.emettre'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('div', { class: 'radios', role: 'radiogroup', 'aria-label': t('pki.source') }, rS('noms', t('pki.s_noms')), rS('csr', t('pki.s_csr'))), zNoms, zCsr,
    h('div', { class: 'form-2' }, champ(t('regle.duree'), iDuree, t('regle.duree_aide')), h('div', { class: 'champ champ-case' }, cClient.el)),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  const src = () => $('input[name=em-s]:checked', form).value;
  const maj = () => { zNoms.hidden = src() !== 'noms'; zCsr.hidden = src() !== 'csr'; };
  form.addEventListener('change', maj); maj();
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const corps = { duree_jours: Number(iDuree.value) || 90, client: cClient.input.checked };
    if (src() === 'noms') {
      const l = iNoms.value.split(/[\s,;]+/).filter(Boolean);
      if (!l.length) { err.textContent = t('regle.err_noms'); return; }
      corps.noms = l; corps.type_cle = sCle.value;
    } else {
      if (!/-----BEGIN (NEW )?CERTIFICATE REQUEST-----/.test(iCsr.value)) { err.textContent = t('pki.err_csr'); return; }
      corps.csr_pem = iCsr.value.trim();
    }
    envoyer(bt, err, async () => {
      const r = await api(`/api/v1/authorities/${a.id}/issue`, { method: 'POST', body: corps });
      const cn = r.fiche.cn || r.empreinte.slice(0, 16);
      put(dl.el, h('div', { class: 'form-pile' },
        h('div', { class: 'resultat ok' }, ic('check'), h('dl', null, h('dt', null, t('fiche.cn')), h('dd', null, cn), h('dt', null, t('fiche.noms')), h('dd', null, r.fiche.noms.join(', ')),
          h('dt', null, t('fiche.validite')), h('dd', null, t('fiche.du_au', { d1: fmtDate(r.fiche.debut), d2: fmtDate(r.fiche.fin) })), h('dt', null, t('fiche.empreinte')), h('dd', { class: 'mono petit' }, groupes2(r.empreinte)))),
        r.cle_detenue ? h('div', { class: 'note' }, ic('info'), h('span', null, t('pki.cle_gardee'))) : null,
        h('div', { class: 'btn-ligne' }, h('a', { class: 'btn', href: '/api/v1/pem/' + r.empreinte, download: '' }, ic('download'), t('fiche.dl_pem')),
          r.cle_detenue ? bouton(t('fiche.dl_cle'), { ico: 'key', onclick: () => { dl.fermer(); dialogueTelechargement(r.empreinte, cn); } }) : null,
          bouton(t('commun.fermer'), { cls: 'btn-primary', onclick: () => { dl.fermer(); router(); } }))));
    });
  });
  put(dl.el, form);
}
async function dialogueEmis(a) {
  const dl = fenetre(t('pki.emis_titre', { a: a.nom }), { large: true });
  put(dl.el, chargement());
  const dessiner = async () => {
    let l;
    try { l = await api(`/api/v1/authorities/${a.id}/issued`); } catch (e) { put(dl.el, blocErreur(e)); return; }
    if (!l.length) { put(dl.el, h('div', { class: 'dlg-pad' }, vide(t('pki.emis_vide')))); return; }
    put(dl.el, h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, [t('fiche.serie'), t('fiche.sujet'), t('fiche.noms'), t('col.expire_le'), t('pki.emis_le'), t('col.etat')].map(x => h('th', { scope: 'col' }, x)), h('th', null, h('span', { class: 'sr-only' }, t('col.actions'))))),
      h('tbody', null, l.map(e => {
        let noms = [];
        try { noms = JSON.parse(e.noms || '[]'); } catch (x) { noms = []; }
        return h('tr', null, h('td', { class: 'mono petit' }, e.serie.slice(0, 16) + (e.serie.length > 16 ? '…' : '')), h('td', null, e.sujet), h('td', { class: 'petit' }, noms.join(', ')),
          h('td', null, fmtDate(e.fin)), h('td', null, fmtDate(e.date), e.auteur ? h('div', { class: 'faible petit' }, e.auteur) : null),
          h('td', null, e.revoque_le ? h('span', { class: 'pill pill-danger', title: fmtDateHeure(e.revoque_le) }, t('pki.revoque'), ' · ', t('raison.' + e.raison)) : h('span', { class: 'pill pill-ok' }, t('pki.valide'))),
          h('td', null, !e.revoque_le && estAdmin() ? bouton(t('pki.revoquer'), { ico: 'ban', cls: 'btn-sm btn-danger', onclick: () => revoquer(a, e, noms, dessiner) }) : null));
      })))));
  };
  dessiner();
}
function revoquer(a, e, noms, apres) {
  const dl = fenetre(t('pki.revoquer_titre'));
  const err = erreurForm();
  const raisons = ['unspecified', 'keyCompromise', 'superseded', 'cessationOfOperation', 'affiliationChanged'];
  const sR = choix(raisons.map(r => [r, t('raison.' + r)]), 'superseded');
  const bt = h('button', { class: 'btn btn-danger-plein', type: 'submit' }, ic('ban'), t('pki.revoquer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    h('p', { class: 'dlg-texte' }, t('pki.revoquer_texte', { s: e.sujet, n: noms.join(', ') || '—', a: a.nom })),
    h('div', { class: 'note note-warn' }, ic('alert'), h('span', null, h('b', null, t('pki.revoquer_avert')))),
    champ(t('pki.raison'), sR), err,
    h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    envoyer(bt, err, async () => { await api(`/api/v1/authorities/${a.id}/revoke`, { method: 'POST', body: { serie: e.serie, raison: sR.value } }); toast(t('pki.revoque_ok')); dl.fermer(); apres(); });
  });
  put(dl.el, form);
}

/* ================================================================== 5. PKI : comptes ACME (#/acme) */
const ANNUAIRES = [['https://acme-v02.api.letsencrypt.org/directory', 'acme.p_le'], ['https://acme-staging-v02.api.letsencrypt.org/directory', 'acme.p_le_test']];
async function ecranAcme(params, signal) {
  const co = await api('/api/v1/acme/accounts', { signal });
  const actions = estAdmin() ? [bouton(t('acme.creer'), { ico: 'plus', cls: 'btn-primary', onclick: dialogueCompte })] : null;
  const table = co.length ? h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('caption', { class: 'sr-only' }, t('nav.acme')),
    h('thead', null, h('tr', null, [t('col.etat'), t('col.nom'), t('acme.annuaire'), t('acme.contact'), t('acme.autorite_col'), t('acme.cree')].map(x => h('th', { scope: 'col' }, x)), h('th', null, h('span', { class: 'sr-only' }, t('col.actions'))))),
    h('tbody', null, co.map(c => h('tr', null,
      h('td', null, c.etat === 'valide' ? h('span', { class: 'pill pill-ok' }, t('acme.e_valide')) : h('span', { class: 'pill pill-warn' }, t('acme.e_nouveau'))),
      h('td', { class: 'td-nom' }, h('b', null, c.nom)), h('td', { class: 'mono petit' }, c.annuaire), h('td', null, c.contact || '—'),
      h('td', null, c.autorites_pem ? t('acme.autorite_propre') : t('acme.autorite_systeme')), h('td', null, fmtDate(c.cree)),
      h('td', { class: 'td-actions' }, estAdmin() ? h('button', { type: 'button', class: 'btn btn-sm btn-ghost btn-danger', title: t('commun.supprimer'), 'aria-label': t('acme.supprimer_de', { c: c.nom }), onclick: () => supprimerCompte(c) }, ic('trash')) : null)))))) :
    h('div', { class: 'vide-grand' }, ic('acme'), h('h2', null, t('acme.vide_titre')), h('p', null, t('acme.vide_texte')), estAdmin() ? bouton(t('acme.creer'), { ico: 'plus', cls: 'btn-primary', onclick: dialogueCompte }) : null);
  const ty = await types();
  const note = h('div', { class: 'note' + (ty.port_acme ? '' : ' note-warn') }, ic('info'), h('span', null, ty.port_acme ? t('acme.note_http', { p: ty.port_acme }) : h('b', null, t('regle.http_inactif'))));
  return { node: h('div', { class: 'page' }, entete(t('nav.acme'), t('acme.sous'), actions), h('section', { class: 'card' }, h('div', { class: 'card-body flush' }, table)), note) };
}
function dialogueCompte() {
  const dl = fenetre(t('acme.creer_titre'), { large: true });
  const err = erreurForm();
  const iNom = entree({ maxLength: 80 });
  const sPreset = choix([...ANNUAIRES.map(([u, k]) => [u, t(k)]), ['', t('acme.p_autre')]], '');
  const iAnn = entree({ class: 'input mono', type: 'url', maxLength: 500 });
  sPreset.addEventListener('change', () => { iAnn.value = sPreset.value; });
  const iContact = entree({ type: 'text', maxLength: 200 });
  const taPem = h('textarea', { class: 'input mono', rows: 4, spellcheck: 'false' });
  const iKid = entree({ class: 'input mono' }), iHmac = entree({ type: 'password', class: 'input mono', autocomplete: 'new-password' });
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('acme.inscrire'));
  const form = h('form', { class: 'form-pile', novalidate: true }, h('p', { class: 'dlg-texte' }, t('acme.creer_texte')),
    h('div', { class: 'form-2' }, champ(t('acme.nom'), iNom), champ(t('acme.modele'), sPreset)),
    champ(t('acme.annuaire'), iAnn, t('acme.annuaire_aide')), champ(t('acme.contact'), iContact, t('acme.contact_aide')),
    h('details', { class: 'avance' }, h('summary', null, t('acme.interne')), h('div', { class: 'form-pile' }, champ(t('acme.autorite_pem'), taPem, t('acme.autorite_pem_aide')))),
    h('details', { class: 'avance' }, h('summary', null, t('acme.eab')), h('p', { class: 'aide' }, t('acme.eab_aide')), h('div', { class: 'form-2' }, champ(t('acme.eab_kid'), iKid), champ(t('acme.eab_hmac'), iHmac))),
    err, h('div', { class: 'btn-ligne' }, h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dl.fermer() }, t('commun.annuler')), bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    if (!iNom.value.trim()) { err.textContent = t('acme.err_nom'); iNom.focus(); return; }
    if (!/^https:\/\/\S+$/.test(iAnn.value.trim())) { err.textContent = t('acme.err_annuaire'); iAnn.focus(); return; }
    if (iContact.value.trim() && !/^[^@\s,]+@[^@\s,]+(,\s*[^@\s,]+@[^@\s,]+)*$/.test(iContact.value.trim())) { err.textContent = t('acme.err_contact'); iContact.focus(); return; }
    if (!!iKid.value.trim() !== !!iHmac.value.trim()) { err.textContent = t('acme.err_eab'); return; }
    envoyer(bt, err, async () => {
      await api('/api/v1/acme/accounts', { method: 'POST', body: { nom: iNom.value.trim(), annuaire: iAnn.value.trim(), contact: iContact.value.replace(/\s/g, ''), autorites_pem: taPem.value.trim() || null, eab_kid: iKid.value.trim(), eab_hmac: iHmac.value.trim() } });
      toast(t('acme.cree_ok', { c: iNom.value.trim() })); dl.fermer(); router();
    });
  });
  put(dl.el, form);
  setTimeout(() => iNom.focus(), 30);
}
async function supprimerCompte(c) {
  if (!await confirmer(t('acme.suppr_titre'), t('acme.suppr_texte', { c: c.nom, a: c.annuaire }), t('commun.supprimer'))) return;
  try { await api('/api/v1/acme/accounts/' + c.id, { method: 'DELETE' }); toast(t('acme.supprime', { c: c.nom })); router(); } catch (e) { toast(e.message, true); }
}

/* ================================================================== 6. Réglages (#/settings) */
async function ecranReglages(params, signal) {
  const r = await api('/api/v1/settings', { signal });
  K.reglages = r;
  const err = erreurForm();
  const iSeuils = entree({ value: r.seuils_jours.join(', '), class: 'input mono' });
  const iInt = entree({ type: 'number', min: 1, max: 168, value: r.intervalle_collecte_h });
  const iDelai = entree({ type: 'number', min: 2, max: 60, value: r.delai_sonde_s });
  const iAdm = entree({ value: r.adresses_admises.join(', '), class: 'input mono' });
  const cAuto = caseACocher(t('reg.auto'), r.renouvellement_auto);
  const cNom = caseACocher(t('reg.alerte_nom'), r.alerte_nom);
  const cAuto2 = caseACocher(t('reg.alerte_auto_signe'), r.alerte_auto_signe);
  const apercu = h('div', { class: 'seuils-apercu', 'aria-live': 'polite' });
  const lireSeuils = () => iSeuils.value.split(/[\s,;]+/).filter(Boolean).map(Number);
  const majApercu = () => {
    const s = lireSeuils();
    const ok = s.length >= 1 && s.length <= 6 && s.every(n => Number.isInteger(n) && n >= 1 && n <= 365);
    iSeuils.setAttribute('aria-invalid', String(!ok));
    if (!ok) { put(apercu, h('span', { class: 'danger-txt petit' }, t('reg.err_seuils'))); return; }
    const tri = [...new Set(s)].sort((a, b) => b - a);
    put(apercu, tri.map((n, i) => h('span', { class: 'pill ' + (i === tri.length - 1 ? 'etat-critique' : 'etat-echeance') }, t('reg.palier', { n: nf(n) }))),
      h('span', { class: 'faible petit' }, t('reg.palier_note', { n: nf(Math.min(...tri)), m: nf(Math.max(...tri)) })));
  };
  iSeuils.addEventListener('input', majApercu); majApercu();
  const bt = h('button', { class: 'btn btn-primary', type: 'submit' }, ic('check'), t('commun.enregistrer'));
  const form = h('form', { class: 'form-pile', novalidate: true },
    carte(t('reg.alertes'), 'clock', h('div', { class: 'form-pile' }, champ(t('reg.seuils'), iSeuils, t('reg.seuils_aide')), apercu, cNom.el, cAuto2.el,
      h('div', { class: 'aide' }, t('reg.alertes_note'), ' ', aLeRole('admin') ? h('a', { href: '#/alerts' }, t('reg.alertes_lien')) : null))),
    carte(t('reg.collecte'), 'refresh', h('div', { class: 'form-2' }, champ(t('reg.intervalle'), iInt, t('reg.intervalle_aide')), champ(t('reg.delai'), iDelai, t('reg.delai_aide')), champ(t('reg.adresses'), iAdm, t('reg.adresses_aide')))),
    carte(t('reg.renouvellement'), 'rule', h('div', { class: 'form-pile' }, cAuto.el, h('div', { class: 'aide' }, t('reg.auto_aide')),
      h('dl', { class: 'champs' }, h('dt', null, t('reg.port_acme')), h('dd', null, r.port_acme ? h('span', null, mono(String(r.port_acme)), ' ', h('span', { class: 'faible' }, t('reg.port_acme_aide'))) : h('span', { class: 'warn-txt' }, t('reg.port_acme_off')))))),
    err, h('div', { class: 'btn-ligne' }, bt));
  form.addEventListener('submit', ev => {
    ev.preventDefault();
    const s = lireSeuils();
    if (!(s.length >= 1 && s.length <= 6 && s.every(n => Number.isInteger(n) && n >= 1 && n <= 365))) { err.textContent = t('reg.err_seuils'); iSeuils.focus(); return; }
    const ih = Number(iInt.value), ds = Number(iDelai.value);
    if (!Number.isInteger(ih) || ih < 1 || ih > 168) { err.textContent = t('reg.err_intervalle'); iInt.focus(); return; }
    if (!Number.isInteger(ds) || ds < 2 || ds > 60) { err.textContent = t('reg.err_delai'); iDelai.focus(); return; }
    envoyer(bt, err, async () => {
      K.reglages = await api('/api/v1/settings', { method: 'PUT', body: { seuils_jours: s, intervalle_collecte_h: ih, delai_sonde_s: ds, renouvellement_auto: cAuto.input.checked, alerte_nom: cNom.input.checked, alerte_auto_signe: cAuto2.input.checked, adresses_admises: iAdm.value.split(/[\s,;]+/).filter(Boolean) } });
      iSeuils.value = K.reglages.seuils_jours.join(', '); iAdm.value = K.reglages.adresses_admises.join(', '); majApercu();
      toast(t('reg.ok'));
    });
  });
  return { node: h('div', { class: 'page page-etroite' }, entete(t('reg.titre'), t('reg.sous')), form) };
}

/* ================================================================== 7. Ports (#/ports, composant commun ports-view.js) */
async function ecranPorts() {
  if (!window.PORTS_DATA || !window.PortsView) throw new Error(t('ports.absent'));
  const zone = h('div', { class: 'card ports-vue' });
  const page = h('div', { class: 'page ports-page' }, entete(t('adm.ports')), zone);
  const theme = () => (document.documentElement.getAttribute('data-theme') === 'clair' ? 'light' : 'dark');
  let courant = theme();
  const rendre = () => window.PortsView.render(zone, window.PORTS_DATA, LANGUE === 'en' ? 'en' : 'fr', courant);
  const obs = new MutationObserver(() => { if (theme() !== courant) { courant = theme(); rendre(); } });
  obs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return { node: page, monte: rendre, detruire: () => obs.disconnect() };
}

/* ================================================================== entrée dans l'appli / connexion */
function traduirePage() {
  $$('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-attr]').forEach(el => el.dataset.i18nAttr.split(/\s+/).forEach(p => { const [a, k] = p.split(':'); if (a && k) el.setAttribute(a, t(k)); }));
}
function majUtilisateur(moi) {
  K.moi = moi;
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = moi ? libRole(moi.role) : '';
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').title = t('tb.connecte', { u: nom });
  const adm = $('#nav-admin');
  adm.innerHTML = socleNavAdmin();                      // HTML du socle (libellés échappés par esc())
  adm.hidden = false;
  remplirMenuUtilisateur($('#menu-user'), moi);
}
function basculerMenu(ouvrir) {
  const menu = $('#menu-user'), bt = $('#tb-user');
  const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  bt.setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]', menu); if (p) p.focus(); }
}
function fermerNavMobile() { document.body.classList.remove('nav-open'); $('#nav-scrim').hidden = true; }
let appliLancee = false, sessionExpiree = false, ancreRetour = '';
function entrerAppli(moi, a) {
  if (!moi) { afficherAcces(false, true); return; }
  sessionExpiree = false;
  majUtilisateur(moi);
  put($('#plein'));
  $('#plein').hidden = true;
  document.body.classList.remove('mode-plein');
  if (a && a !== '#' && a !== '#/' && location.hash !== a) history.replaceState(null, '', location.pathname + a);
  if (!appliLancee) {
    appliLancee = true;
    window.addEventListener('hashchange', () => { basculerMenu(false); router(); });
    setInterval(() => { if (!sessionExpiree && !document.hidden) rafraichirCompteurs(); }, 300000);
    setInterval(() => { if (!sessionExpiree && estAdmin()) chargerMaj(); }, 3600000);
  }
  if (estAdmin()) chargerMaj();
  api('/api/v1/health').then(s => { $('#tb-ver').textContent = 'v' + (s.version || '?'); put($('#nav-foot'), t('nav.version', { v: s.version || '?' })); }).catch(() => {});
  rafraichirCompteurs();
  router();
}
function sessionPerdue() {
  if (sessionExpiree || document.body.classList.contains('mode-plein')) return;
  sessionExpiree = true;
  ancreRetour = location.hash;
  if (K.vue && K.vue.detruire) K.vue.detruire();
  K.vue = null; K.seq++;
  basculerMenu(false);
  $$('.voile-dlg, .dlg').forEach(x => x.remove());
  afficherAcces(true);
}
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    put(plein, h('div', { class: 'plein-erreur' }, blocErreur(e), bouton(t('commun.reessayer'), { ico: 'refresh', cls: 'btn-primary', onclick: () => afficherAcces(expiree) })));
    return;
  }
  const a = ancreRetour || location.hash;
  ancreRetour = '';
  if (etat.connecte) { entrerAppli(etat.connecte, a); return; }
  document.title = (statut ? t('wiz.titre_page') : t('cnx.titre')) + ' — kertivo';
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => entrerAppli(moi, vers || a) });
  else ecranConnexion(plein, etat, { ancre: a, expiree, surConnecte: moi => entrerAppli(moi, a) });
}
function demarrer() {
  traduirePage();
  const q = $('#tb-q');
  const indice = () => $('#tb-search').classList.toggle('rempli', !!q.value);
  q.addEventListener('input', indice);
  $('#tb-search').addEventListener('submit', ev => { ev.preventDefault(); const v = q.value.trim(); location.hash = ancre('certificates', { q: v }); });
  $('#nav-toggle').addEventListener('click', () => { const on = !document.body.classList.contains('nav-open'); document.body.classList.toggle('nav-open', on); $('#nav-scrim').hidden = !on; });
  $('#nav-scrim').addEventListener('click', fermerNavMobile);
  $('#nav-maj').addEventListener('click', () => { location.hash = '#/updates'; });
  $('#tb-user').addEventListener('click', ev => { ev.stopPropagation(); basculerMenu(); });
  $('#menu-user').addEventListener('click', ev => {
    ev.stopPropagation();
    const b = ev.target.closest('[data-act]');
    if (!b) return;
    basculerMenu(false);
    if (b.dataset.act === 'deconnexion') deconnecterSocle();
    else if (b.dataset.act === 'compte') ouvrirMonCompte();
    else if (b.dataset.act === 'apropos') location.hash = '#/about';
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) basculerMenu(false); });
  document.addEventListener('keydown', ev => { if (ev.key === 'Escape' && !$('#menu-user').hidden) { basculerMenu(false); $('#tb-user').focus(); } });
  const meta = () => { const m = document.querySelector('meta[name="color-scheme"]'); if (m) m.setAttribute('content', kyTheme.actuel() === 'clair' ? 'light' : 'dark'); };
  kyTheme.surChangement(meta); meta();
  const erreur = new URLSearchParams(location.search).get('erreur');
  if (erreur !== null) { ERREUR_RETOUR = erreur; history.replaceState(null, '', location.pathname + location.hash); }
  afficherAcces();
}

window.KERTIVO = { sessionPerdue };
document.addEventListener('DOMContentLoaded', demarrer);
})();
