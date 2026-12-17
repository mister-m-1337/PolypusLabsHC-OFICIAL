'use strict';
const $ = id => document.getElementById(id);
const base = '/api/sessions';
const statuses = {pending:'Pendente',completed:'Concluída',expired:'Expirada',revoked:'Revogada'};
let adminToken = '';
async function api(path, body) {
    const headers = {};
    if (adminToken) headers.Authorization = 'Bearer ' + adminToken;
    const opt = {headers, cache:'no-store'};
    if (body !== undefined) {
        opt.method = 'POST'; headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body);
    }
    const response = await fetch(path, opt);
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'Falha na operação');
    return data;
}
function error(e) { $('status').textContent = e.message; }
function saveJSON(data) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:'application/json'}));
    const a = document.createElement('a'); a.href=url; a.download='connection-evidence.json';
    document.body.append(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(url),1000);
}
async function refresh() {
    const rows = await api(base);
    $('total').textContent=rows.length;
    $('completed').textContent=rows.filter(r=>r.status==='completed').length;
    $('pending').textContent=rows.filter(r=>r.status==='pending').length;
    $('history').replaceChildren();
    if (!rows.length) $('history').textContent='Nenhuma sessão criada.';
    for (const row of rows) {
        const item=document.createElement('div'); item.className='item';
        const label=document.createElement('div'); label.textContent=statuses[row.status];
        const id=document.createElement('code'); id.textContent=row.id.slice(0,12)+' · expira '+new Date(row.expires).toLocaleTimeString(); label.append(id);
        const actions=document.createElement('div');
        if (row.status==='pending') {
            const a=document.createElement('a'); a.href='/test/'+row.id; a.textContent='Abrir'; a.target='_blank'; a.rel='noopener'; actions.append(a);
        }
        if (row.evidence) {
            const b=document.createElement('button'); b.textContent='Exportar'; b.onclick=()=>saveJSON(row); actions.append(b);
        }
        if (row.status!=='revoked') {
            const b=document.createElement('button'); b.className='secondary'; b.textContent='Revogar e apagar evidência';
            b.onclick=()=>api(base+'/'+row.id+'/revoke',{}).then(refresh).catch(error); actions.append(b);
        }
        item.append(label,actions); $('history').append(item);
    }
}
async function main(){
    const match=location.pathname.match(/^\/test\/([a-f0-9]{32})$/);
    if (match) {
        $('participant').hidden=false;
        const path=base+'/'+match[1];
        const config=await api('/api/config');
        $('external').disabled=!config.lookup_enabled;
        $('lookup-state').textContent=config.lookup_enabled ? 'Disponível, opcional.' : 'Desabilitado pelo operador.';
        let session=await api(path);
        const render=()=>{
            $('test-description').textContent=statuses[session.status];
            $('evidence').textContent=session.evidence ? JSON.stringify(session.evidence,null,2) : '';
            $('consent').checked=false; $('consent').disabled=session.status!=='pending';
            $('complete').disabled=true;
            $('revoke').disabled=session.status==='revoked';
            $('participant-export').disabled=!session.evidence;
        };
        render();
        $('consent').onchange=()=>{
            $('complete').disabled=!$('consent').checked || session.status!=='pending';
            if (!$('consent').checked) $('external').checked=false;
        };
        $('complete').onclick=async()=>{
            if (!$('consent').checked || session.status!=='pending') return;
            $('complete').disabled=true;
            try {
                const browser_metadata={user_agent:navigator.userAgent,language:navigator.language,
                    timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,screen_width:screen.width,screen_height:screen.height};
                session=await api(path+'/complete',{consent:true,external_lookup_consent:$('external').checked,browser_metadata});
                render(); $('status').textContent='Coleta concluída. Evidência armazenada no servidor por até 24h, com limpeza no próximo acesso.';
            } catch(e) { error(e); $('complete').disabled=!$('consent').checked; }
        };
        $('revoke').onclick=async()=>{
            try { session=await api(path+'/revoke',{}); render(); $('status').textContent='Sessão revogada. Evidência removida do banco ativo; exportações e consultas externas já feitas não são desfeitas.'; }
            catch(e) { error(e); }
        };
        $('participant-export').onclick=()=>{if(session.evidence) saveJSON(session);};
    } else {
        $('admin').hidden=false;
        $('login').onsubmit=async e=>{
            e.preventDefault(); adminToken=$('token').value; $('token').value='';
            try { await refresh(); $('operator').hidden=false; $('login').hidden=true; $('status').textContent='Operador autenticado.'; }
            catch(e) { adminToken=''; error(e); }
        };
        $('logout').onclick=()=>location.reload();
        $('create').onsubmit=async e=>{
            e.preventDefault();
            try {
                const s=await api(base,{ttl:Number($('ttl').value)});
                const link=location.origin+'/test/'+s.id;
                $('link').value=link; $('open').href=link; $('generated').hidden=false;
                await refresh(); $('status').textContent='Sessão criada. Compartilhe somente com o participante autorizado.';
            } catch(e) { error(e); }
        };
        $('refresh').onclick=()=>refresh().catch(error);
        $('export').onclick=()=>api(base).then(saveJSON).catch(error);
    }
}
window.addEventListener('pagehide', ()=>{adminToken='';});
main().catch(error);
