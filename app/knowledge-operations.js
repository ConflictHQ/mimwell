/* Optional composable workbench. The selected host owns identity and writers. */
(function(global) {
  'use strict';
  const ceiling=4194304;
  const node=(tag,text)=>{const el=document.createElement(tag);if(text!=null)el.textContent=text;return el;};
  const canonical=value=>Array.isArray(value)?'['+value.map(canonical).join(',')+']':value&&typeof value==='object'?'{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}':JSON.stringify(value);
  const same=(a,b)=>canonical(a)===canonical(b);
  async function validate(report,request) {
    if(!['knowledge-operation-request/v1','knowledge-operation-request/v2','knowledge-operation-request/v3','knowledge-operation-request/v4','knowledge-operation-request/v5','knowledge-operation-request/v6','knowledge-operation-request/v9','knowledge-operation-request/v10','knowledge-operation-request/v11','knowledge-operation-request/v12','knowledge-operation-request/v13','knowledge-operation-request/v14'].includes(request.format)||
      report?.format!==request.format.replace('knowledge-operation-request/','knowledge-operation/')||report.state!=='completed'||
      report.authority!==request.authority||report.operation!==request.operation||
      typeof report.nativeWire!=='string'||!/^[a-f0-9]{64}$/.test(report.nativeSha256)||
      typeof report.requestWire!=='string'||!/^[a-f0-9]{64}$/.test(report.requestSha256)||
      !report.authorization?.principal||!report.authorization.evaluatedAt||!report.authorization.revalidatedAt)
      throw Error('Invalid operation response');
    const raw=new TextEncoder().encode(report.nativeWire);
    if(raw.length>ceiling)throw Error('Native result too large');
    const sha=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)),b=>b.toString(16).padStart(2,'0')).join('');
    if(sha!==report.nativeSha256||!same(JSON.parse(report.nativeWire),report.native))throw Error('Native result changed');
    const requestBytes=new TextEncoder().encode(report.requestWire);
    const requestSha=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',requestBytes)),b=>b.toString(16).padStart(2,'0')).join('');
    if(requestSha!==report.requestSha256||!same(JSON.parse(report.requestWire),request))throw Error('Operation request changed');
    return report.native;
  }
  async function discoverAuthority(call,{nativeData=false}={}) {
    const current=await call('authority.inspect',{},'v1');
    if(current?.driver==='files')return current; // Existing files and publication groups keep their own protocol.
    if(nativeData){
      try{return await call('authority.inspect',{},'v12');}
      catch(error){if(error.status!==400)throw error;return discoverAuthority(call);}
    }
    try{return await call('authority.inspect',{},'v9');}
    catch(error){
      if(error.status!==400)throw error;
      // Unsupported v9 is not cached permission. Read v1 AGAIN under current identity/host.
      return call('authority.inspect',{},'v1');
    }
  }
  async function selectBrowsedRecord(call,page,row) {
    if(page?.format!=='native-collection-page/v1'||!page.rows?.some(value=>same(value,row))||
      row.collection!==page.collection||row.editableWholeRecord!==true)throw Error('Current whole-record selection unavailable');
    // Recheck the original page basis/visibility before the independent canonical
    // get. The get revision must still equal the listed revision; neither response
    // grants write authority or bypasses the existing editor's owner checks.
    await call('collection.browse',{collection:page.collection,limit:1,
      cursor:{basisSha256:page.basisSha256,after:row.record,asOf:page.asOf}},'v13');
    const observed=await call('record.get',{record:row.record});
    if(!observed?.record||observed.deleted||observed.withheldRelations||observed.revision!==row.revision||
      observed.record.id!==row.record||observed.record.collection!==page.collection)throw Error('Listed record changed; refresh the collection');
    return observed;
  }
  function nativeObjectWires(wire,{maxBytes=262144,maxNodes=16384,maxDepth=72}={}){
    if(typeof wire!=='string'||new TextEncoder().encode(wire).length>maxBytes||(JSON.parse(wire)===null||typeof JSON.parse(wire)!=='object'||Array.isArray(JSON.parse(wire))))throw Error('A bounded JSON correction object is required');
    let nodes=0;const space=i=>{while(/\s/.test(wire[i]||'')&&i<wire.length)i++;return i;};
    function stringEnd(i){for(i++;i<wire.length;i++){if(wire[i]==='\\')i++;else if(wire[i]==='"')return i+1;}throw Error('Invalid JSON text');}
    function end(i,depth=0){
      i=space(i);if(++nodes>maxNodes||depth>maxDepth)throw Error('JSON correction structure exceeds bound');
      if(wire[i]==='"')return stringEnd(i);
      if(wire[i]==='{'||wire[i]==='['){const close=wire[i]==='{'?'}':']',isObject=wire[i]==='{';i=space(i+1);
        while(wire[i]!==close){if(isObject){i=space(stringEnd(i));if(wire[i++]!==':')throw Error('Invalid JSON field');}i=space(end(i,depth+1));if(wire[i]===close)break;if(wire[i++]!==',')throw Error('Invalid JSON value');i=space(i);}return i+1;}
      while(i<wire.length&&!/[\s,}\]]/.test(wire[i]))i++;return i;
    }
    const result=Object.create(null);let i=space(0);if(wire[i++]!=='{')throw Error('JSON object required');i=space(i);
    while(wire[i]!=='}'){
      const after=stringEnd(i),name=JSON.parse(wire.slice(i,after));if(Object.hasOwn(result,name)||name.length>2000)throw Error('Duplicate or invalid JSON field');i=space(after);if(wire[i++]!==':')throw Error('Invalid JSON field');i=space(i);const afterValue=end(i);result[name]=wire.slice(i,afterValue);i=space(afterValue);if(wire[i]==='}')break;if(wire[i++]!==',')throw Error('Invalid JSON object');i=space(i);
    }
    if(Object.keys(result).length>256)throw Error('Native data fields exceed bound');
    return result;
  }
  function mount(host,options={}) {
    host.replaceChildren();
    const wires=new WeakMap();
    let expectedOwner=null;
    const jsonValues=options.jsonValueEditing===true?global.KBRegisteredJSONValues:null;
    if(options.jsonValueEditing===true&&!jsonValues)throw Error('Selected JSON value editor module unavailable');
    let fileValuePreview=null,fileValuePreviewButton=null;
    let capabilities=null, agentAvailable=false;
    const requiredOperations={
      'source-list':['source.list'],'source-next':['source.list'],'source-inspect':['source.inspect'],
      'source-capture':['source.capture','source.extraction-preview'],'source-extract':['source.extract'],
      'record-get':['record.get'],'record-browse':['collection.browse','record.get'],'record-browse-next':['collection.browse','record.get'],'collection-semantics':['collection.semantic-inspect'],
      'record-history':['record.history'],
      'proposal-list':['proposal.list'],'proposal-next':['proposal.list'],'proposal-inspect':['proposal.inspect'],
      'proposal-approve':['proposal.review'],'proposal-reject':['proposal.dispose'],'proposal-defer':['proposal.dispose'],
      'proposal-withdraw':['proposal.dispose'],'proposal-commit':['proposal.commit'],
      'publication-preview':['publication.preview'],'publication-deliver':['publication.deliver'],
      'transfer-preview':['transfer.preview'],'transfer-download':['transfer.download'],
      'file-inspect':['file.inspect'],'file-history':['file.history'],'file-propose':['file.propose'],
      'file-proposal-inspect':['file.proposal-inspect'],'file-review':['file.review'],'file-publish':['file.publish'],
      'file-group-inspect':['file.group.inspect'],'file-group-propose':['file.group.propose'],
      'file-group-propose-binary':['file.group.propose-binary'],'file-group-proposal-inspect':['file.group.proposal-inspect'],
      'file-group-review':['file.group.review'],'file-group-status':['file.group.status'],
      'file-group-publish':['file.group.destination-publish']
    };
    let sequence=0, controller=null, activeWrite=false, activeMutation=null, uncertain=null, nativeAttempt=null, pendingNative=null, pendingFile=null, principal=null, description=null, selectedRecord=null,
      capture=null, extraction=null, sourcePreview=null, proposal=null, publication=null, transfer=null, sourcePage=null, proposalPage=null,
      fileSource=null, fileProposal=null, fileHistory=null, fileAttempt=null, fileProfile=null, fileProfileSha=null, recordPage=null;
    const fileRecordInputs=new Map();
    let nativeDataProfile=null;
    const nativeDataInputs=new Map();
    const inputs={}, buttons=[], outputs=[];
    const status=node('p','Choose the knowledge well you are allowed to change, then connect to begin.');status.setAttribute('role','status');
    const identity=node('p');identity.className='ko-coordinate';
    const capabilityView=node('section');capabilityView.className='ko-panel ko-capabilities';capabilityView.hidden=true;capabilityView.setAttribute('aria-label','Available actions');
    const settings=node('section');settings.className='ko-connect';
    function field(parent,name,label,{type='text',value=''}={}) {
      const plain={authority:'Knowledge well to change',record:'Record reference',collection:'Type of information',evidence:'Source for this change',reason:'Why this should change',reviewCollection:'Type of suggestion'};
      const wrap=node('label',plain[name]||label),input=node(type==='textarea'?'textarea':type==='select'?'select':'input');
      input.id='ko-'+name;input.name=name;if(input.tagName==='INPUT')input.type=type;
      if(type!=='select'){input.value=value;input.maxLength=type==='textarea'?65536:2000;}
      if(type==='textarea')input.rows=5;
      wrap.htmlFor=input.id;wrap.append(input);parent.append(wrap);inputs[name]=input;return input;
    }
    field(settings,'authority','Authority',{value:options.authority||''});
    let ownerAlias=inputs.authority.value;
    function button(parent,name,label,handler,{ready=false}={}) {
      const control=node('button',label);control.type='button';control.dataset.action=name;control.disabled=!ready;
      control.onclick=()=>{if(!controller)handler();};parent.append(control);buttons.push(control);return control;
    }
    function syncCapabilities(){
      for(const control of buttons){
        const required=requiredOperations[control.dataset.action];
        if(required&&(!capabilities||required.some(operation=>!capabilities.operations.includes(operation))))control.disabled=true;
      }
      const browseAvailable=capabilities?.collectionBrowseVersions?.includes('v13')===true;
      listRecords.hidden=nextRecords.hidden=browserView.hidden=!browseAvailable;
      if(!browseAvailable){listRecords.disabled=true;nextRecords.disabled=true;}
      if(!capabilities||!['proposal.propose','record.patch-propose'].some(operation=>capabilities.operations.includes(operation)))proposeButton.disabled=true;
      const canDraft=capabilities&&['proposal.propose','record.patch-propose'].some(operation=>capabilities.operations.includes(operation));
      for(const name of ['title','text','reason','evidence','nativePatch','agentInstruction','relationAddType','relationAddTarget','relationRemoveType','relationRemoveTarget'])inputs[name].disabled=!canDraft;
      const patchV9=capabilities?.recordPatchVersions?.includes('v9')===true;
      for(const name of ['nativePatch','relationAddType','relationAddTarget','relationRemoveType','relationRemoveTarget'])inputs[name].disabled=!canDraft||!patchV9;
      agentDraft.disabled=!agentAvailable||!selectedRecord?.record||!patchV9||!capabilities?.operations.includes('record.patch-propose');
      const dataReady=canDraft&&capabilities?.recordPatchVersions?.includes("v12")===true&&nativeDataProfile!==null;
      for(const control of [inputs.nativeDataSet,inputs.nativeDataRemove,...nativeDataInputs.values()])control.disabled=!dataReady;
      syncFileRecord();
      renderNativePending();
    }
    const tabs=node('nav');tabs.className='ko-tabs';tabs.setAttribute('aria-label','Knowledge tasks');
    const panels={};
    for(const [key,label] of [['collect','Collect'],['record','Record'],['review','Review'],['publish','Publish'],['transfer','Export'],['files','Files']]) {
      const panel=node('section');panel.className='ko-panel';panel.dataset.panel=key;panel.hidden=key!=='collect';
      const tab=button(tabs,'tab-'+key,label,()=>show(key),{ready:true});tab.setAttribute('aria-controls','ko-panel-'+key);
      tab.setAttribute('aria-expanded',String(!panel.hidden));panel.id='ko-panel-'+key;
      panel.append(node('h2',label));panels[key]=panel;
    }
    function show(key) {
      for(const [name,panel] of Object.entries(panels)){panel.hidden=name!==key;host.querySelector('[data-action="tab-'+name+'"]').setAttribute('aria-expanded',String(name===key));}
    }
    function output(parent,label) {
      const section=node('section');section.setAttribute('aria-label',label);parent.append(section);outputs.push(section);return section;
    }
    function display(target,title,value) {
      target.replaceChildren(node('h3',title));const exactFile=value?.writer==='json-commit'&&value?.proposalSha256?wires.get(value):null;
      const pre=node('pre',typeof value==='string'?value:exactFile||JSON.stringify(value,null,2));
      if(typeof value!=='string'){pre.setAttribute('data-kb-advanced','');const hint=node('p','Details loaded. Show all writing details to inspect the exact response before continuing.');hint.className='kb-easy-only';target.append(hint);}target.append(pre);
    }
    const guidance=node('p','Add material, inspect the record, then propose a change for review. Nothing is accepted or applied just by switching views.');
    guidance.className='kb-easy-only';host.append(guidance);
    const exact=node('button','Show all writing details');exact.type='button';exact.className='kb-easy-only';exact.setAttribute('data-kb-show-advanced','');host.append(exact);
    const c=panels.collect;
    const sourceList=output(c,'Registered sources');
    async function discoverSources(cursor=null){
      return task('Loading readable source registrations…',false,async call=>{
        sourcePage=await call('source.list',{limit:25,cursor});sourceList.replaceChildren(node('h3','Registered sources'));
        sourceList.append(node('p',sourcePage.visibleTotal+' readable registrations. Availability has not been observed.'));
        const list=node('ul');list.className='review-selection';sourceList.append(list);
        for(const source of sourcePage.sources){
          const item=node('li');item.append(node('span',source.source+' · '+source.mediaType+' '));
          const select=node('button','Inspect source');select.type='button';select.dataset.source=source.source;
          select.onclick=()=>{if(controller)return;inputs.source.value=source.source;inputs.source.dispatchEvent(new Event('input'));inspectSource.click();};
          item.append(select);list.append(item);
        }
        if(!sourcePage.sources.length)sourceList.append(node('p','No readable registrations in this selection.'));
        nextSources.disabled=!sourcePage.nextCursor;
      });
    }
    const listSources=button(c,'source-list','Browse sources',()=>discoverSources());
    const nextSources=button(c,'source-next','Next sources',()=>discoverSources(sourcePage?.nextCursor));
    field(c,'source','Registered source');
    const sourceView=output(c,'Source preview');
    const inspectSource=button(c,'source-inspect','Inspect source',()=>task('Loading source registration…',false,async call=>{
      const result=await call('source.inspect',{source:inputs.source.value});
      display(sourceView,'Source registration',result);captureButton.disabled=false;
    }));
    const captureButton=button(c,'source-capture','Capture source',()=>task('Capturing the selected source…',true,async call=>{
      capture=sourcePreview=extraction=null;extractButton.disabled=useText.disabled=true;
      capture=await call('source.capture',{source:inputs.source.value,expectedSourceSha256:null});
      sourcePreview=await call('source.extraction-preview',{source:inputs.source.value,captureSha256:capture.captureSha256});
      display(sourceView,'Extraction preview',sourcePreview);extractButton.disabled=false;
    }));
    const extractButton=button(c,'source-extract','Extract text',()=>task('Extracting the captured source…',true,async call=>{
      extraction=null;useText.disabled=true;
      extraction=await call('source.extract',{source:inputs.source.value,captureSha256:capture.captureSha256,expectedProfileSha256:sourcePreview.profileSha256});
      display(sourceView,'Extracted text',extraction.segments.map(segment=>segment.text).join(''));
      sourceView.append(node('p','Capture '+extraction.captureSha256+' · '+extraction.coverage));useText.disabled=false;
    }));
    const useText=button(c,'use-text','Use text in a proposal',()=>{
      if(!extraction)return;inputs.text.value=extraction.segments.map(segment=>segment.text).join('');
      inputs.evidence.value='capture:'+extraction.captureSha256;show('record');
      status.textContent=messageWithUncertainty('Source text copied into the draft. Inspect the record and review the proposed change.');
    });
    const r=panels.record;
    field(r,'record','Record ID',{value:options.record||''});field(r,'collection','Collection',{type:'select'});
    const recordView=output(r,'Record inspection');
    async function inspectRecord(call,ensureCurrent,observed=null){
      selectedRecord=observed||await call('record.get',{record:inputs.record.value});
      if(selectedRecord?.withheldRelations)throw Error('Whole-record editing is unavailable for this scope');
      const value=selectedRecord?.record;
      const capturedDraft=extraction&&inputs.evidence.value==='capture:'+extraction.captureSha256?inputs.text.value:null;
      inputs.nativePatch.value='';draftView.replaceChildren();resetNativeData();
      for(const name of ['relationAddType','relationRemoveType'])inputs[name].replaceChildren();
      for(const name of ['relationAddTarget','relationRemoveTarget'])inputs[name].value='';
      if(value){inputs.collection.value=value.collection;inputs.title.value=value.content.title||'';inputs.text.value=value.content.text||'';}
      if(value&&capabilities?.recordPatchVersions?.includes('v12')){
        const semantics=await call('collection.semantic-inspect',{collection:value.collection},'v12');
        await renderNativeData(semantics.dataProfile,ensureCurrent);
      }
      if(capturedDraft!==null)inputs.text.value=capturedDraft;
      recordView.replaceChildren();
      global.KBReviewCards.record(recordView,value,{title:value?'Current record':'Record unavailable or not created',revision:selectedRecord?.revision});
      if(value)global.KBReviewCards.details(recordView,'Exact record response',wires.get(selectedRecord));
      else recordView.append(node('p','A new proposal still requires permission and an unused identity.'));
      proposeButton.disabled=false;
    }
    const loadRecord=button(r,'record-get','Inspect record',()=>task('Loading the selected record…',false,(call,ensureCurrent)=>inspectRecord(call,ensureCurrent)));
    const browserView=output(r,'Current collection records');
    async function browseRecords(cursor=null){
      return task('Loading readable collection records…',false,async call=>{
        if(!capabilities?.collectionBrowseVersions?.includes('v13'))throw Error('Native collection browser unavailable');
        const page=await call('collection.browse',{collection:inputs.collection.value,limit:25,cursor},'v13');
        if(page.format!=='native-collection-page/v1'||page.collection!==inputs.collection.value||!Array.isArray(page.rows))throw Error('Invalid collection page');
        recordPage=page;browserView.replaceChildren(node('h3','Current collection records'));
        browserView.append(node('p',page.rows.length+' records on this page. '+(page.nextCursor?'More records are available.':'End of this readable selection.')));
        const list=node('ul');browserView.append(list);
        for(const row of page.rows){
          const item=node('li');item.append(node('span',(row.title||row.record)+' · '+row.kind+' · revision '+row.revision+' '));
          const select=node('button','Inspect this record');select.type='button';select.dataset.browseRecord=row.record;
          select.disabled=!row.editableWholeRecord;
          select.onclick=()=>{if(controller)return;task('Checking the selected record…',false,async (selectCall,ensureCurrent)=>{
            const observed=await selectBrowsedRecord(selectCall,page,row);ensureCurrent();inputs.record.value=row.record;
            await inspectRecord(selectCall,ensureCurrent,observed);
          });};
          item.append(select);list.append(item);
        }
        browserView.append(node('p','Owner '+page.owner.authority+' · '+page.owner.contract+'. Membership snapshot '+page.asOf+'. Refresh after five minutes or any authority change.'));
        nextRecords.disabled=!page.nextCursor;
      });
    }
    const listRecords=button(r,'record-browse','Browse collection records',()=>browseRecords());
    const nextRecords=button(r,'record-browse-next','Next records',()=>browseRecords(recordPage?.nextCursor));
    const vocabularyView=output(r,'Adopted vocabulary');
    const historyView=output(r,'Record revision history');
    const loadHistory=button(r,'record-history','Browse recorded revisions',()=>task('Loading recorded revisions…',false,async call=>{
      const history=await call('record.history',{record:inputs.record.value,limit:25});
      historyView.replaceChildren(node('h3','Recorded revisions'));
      if(!history){historyView.append(node('p','Record history unavailable.'));return;}
      historyView.append(node('p','Current revision: '+history.revision),node('p','Earlier history: '+history.priorHistory+'. Historical content is not included in this view.'));
      const list=node('ul');historyView.append(list);
      for(const entry of history.entries){
        const row=node('li',entry.at+' · '+entry.mutation+' · '+entry.revision+' ');
        if(entry.proposal&&capabilities.operations.includes('proposal.inspect')){
          const inspect=node('button','Inspect reviewed change');inspect.type='button';
          inspect.onclick=()=>{if(controller)return;inputs.proposal.value=entry.proposal;inputs.proposal.dispatchEvent(new Event('input'));show('review');loadProposal.click();};row.append(inspect);
        }
        list.append(row);
      }
      if(history.truncated)historyView.append(node('p','Showing the latest '+history.limit+' recorded revisions.'));
      if(!history.entries.length)historyView.append(node('p','No changes have been recorded since import.'));
    }));
    const loadVocabulary=button(r,'collection-semantics','Inspect collection meaning',()=>task('Loading the adopted vocabulary…',false,async (call,ensureCurrent)=>{
      const result=await call('collection.semantic-inspect',{collection:inputs.collection.value},capabilities?.recordPatchVersions?.includes('v12')?'v12':null);
      if(selectedRecord?.record?.collection===inputs.collection.value&&result.dataProfile)await renderNativeData(result.dataProfile,ensureCurrent);
      vocabularyView.replaceChildren();global.KBReviewCards.semantics(vocabularyView,result);
      global.KBReviewCards.details(vocabularyView,'Exact semantic declarations',wires.get(result));
      for(const name of ['relationAddType','relationRemoveType']){
        inputs[name].replaceChildren(new Option('No relationship change',''));
        for(const edge of result.relationships)inputs[name].append(new Option(edge.id,edge.id));
      }
    }));
    field(r,'title','Title');field(r,'text','Text',{type:'textarea'});field(r,'evidence','Evidence reference');field(r,'reason','Reason for change');
    field(r,'relationAddType','Add declared relationship',{type:'select'});field(r,'relationAddTarget','Related record reference');
    field(r,'relationRemoveType','Remove declared relationship',{type:'select'});field(r,'relationRemoveTarget','Relationship target to remove');
    field(r,'nativePatch','Advanced proposed correction (JSON)',{type:'textarea'});
    r.append(node('p','Leave advanced correction blank to use title and text. A correction can change title/text or add/remove declared record relationships. It preserves other native fields. Ordinary authored Term data uses its declared native writer; Registry kind/schema/vocabulary definitions use the separate reviewed source workflow.'));
    const nativeDataView=node('section');nativeDataView.setAttribute('aria-label','Native domain data');r.append(nativeDataView);
    field(r,'nativeDataSet','Advanced domain-data fields to merge (JSON object)',{type:'textarea'}).maxLength=131072;
    field(r,'nativeDataRemove','Domain-data field names to remove (JSON array)',{type:'textarea'});
    function resetNativeData(){nativeDataProfile=null;nativeDataInputs.clear();nativeDataView.replaceChildren();inputs.nativeDataSet.value='';inputs.nativeDataRemove.value='';}
    async function renderNativeData(profile,ensureCurrent){
      ensureCurrent();resetNativeData();
      if(profile?.format!=='native-domain-data-schema/v1'||profile.collection!==selectedRecord?.record?.collection||profile.kind!==selectedRecord.record.kind||profile.pointer!=='/content/data'||profile.writer!=='record.patch-propose'||!Array.isArray(profile.schemas)||profile.schemas.length>4||!/^[a-f0-9]{64}$/.test(profile.sha256))throw Error('Native schema unavailable');
      const record=nativeObjectWires(wires.get(selectedRecord)),content=nativeObjectWires(nativeObjectWires(record.record).content),values=Object.hasOwn(content,'data')?nativeObjectWires(content.data):Object.create(null);
      const declarations=Object.create(null);
      nativeDataView.append(node('h3','Domain data'),node('p','Edit the adopted payload below. Omitted fields remain unchanged. Identity, ownership, protection and review rules remain enforced by this native writer.'));
      for(const row of profile.schemas){
        if(typeof row.wire!=='string'||row.wire.length>262144)throw Error('Native schema exceeds bound');
        const hash=[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(row.wire)))].map(x=>x.toString(16).padStart(2,'0')).join('');ensureCurrent();if(hash!==row.sha256)throw Error('Native schema changed');
        const schema=JSON.parse(row.wire);global.KBReviewCards.details(nativeDataView,row.source,row.wire);
        if(schema&&typeof schema==='object'&&!Array.isArray(schema))for(const [name,decl] of Object.entries(schema.properties||{}))declarations[name]={schema,decl};
      }
      const names=[...new Set([...Object.keys(values),...Object.keys(declarations)])].sort();if(names.length>256)throw Error('Native editor field bound exceeded');
      for(const name of names){
        const row=declarations[name];let decl=row?.decl;
        if(decl&&typeof decl.$ref==='string'&&decl.$ref.startsWith('#/')){let current=row.schema;for(const part of decl.$ref.slice(2).split('/'))current=current?.[part.replace(/~1/g,'/').replace(/~0/g,'~')];decl=current;}
        const wrap=node('label',name),input=node('textarea');input.rows=decl?.type==='string'?2:5;input.maxLength=131072;input.dataset.nativeDataField=name;input.dataset.nativeDataString=String(decl?.type==='string');
        input.value=Object.hasOwn(values,name)?(input.dataset.nativeDataString==='true'?JSON.parse(values[name]):values[name]):'';input.dataset.initialValue=input.value;
        input.addEventListener('input',()=>{inputs.nativePatch.value='';draftView.replaceChildren();});wrap.append(input);nativeDataView.append(wrap);nativeDataInputs.set(name,input);
      }
      ensureCurrent();nativeDataProfile=profile;
    }
    function nativeDataChanges(){
      const advanced=inputs.nativeDataSet.value.trim(),set=advanced?nativeObjectWires(advanced):Object.create(null);
      if(!advanced)for(const [name,input] of nativeDataInputs)if(input.value!==input.dataset.initialValue)set[name]=input.dataset.nativeDataString==='true'?JSON.stringify(input.value):input.value;
      const remove=inputs.nativeDataRemove.value.trim()?JSON.parse(inputs.nativeDataRemove.value):[];
      if(!Array.isArray(remove)||remove.some(x=>typeof x!=='string'||x.length>2000)||new Set(remove).size!==remove.length||remove.some(x=>Object.hasOwn(set,x)))throw Error('Explicit distinct native removals required');
      if(!Object.keys(set).length&&!remove.length)return null;
      if(!nativeDataProfile||!capabilities?.recordPatchVersions?.includes('v12'))throw Error('Inspect the current native data schema first');
      for(const wire of Object.values(set)){if(!wire.trim())throw Error('Use explicit removal for absent fields');JSON.parse(wire);}
      const result='{"set":{'+Object.entries(set).map(([key,wire])=>JSON.stringify(key)+':'+wire).join(',')+'},"remove":'+JSON.stringify(remove)+'}';
      if(new TextEncoder().encode(result).length>131072)throw Error('Native data correction exceeds bound');return result;
    }
    for(const input of [inputs.nativeDataSet,inputs.nativeDataRemove])input.addEventListener('input',()=>{inputs.nativePatch.value='';draftView.replaceChildren();});
    const draftView=output(r,'Author-agent draft');
    field(r,'agentInstruction','Ask the author agent for a correction',{type:'textarea'});
    const agentDraft=button(r,'author-agent-draft','Draft a correction',()=>task('Drafting against the current governed source…',false,async (call,ensureCurrent,signal)=>{
      if(!selectedRecord?.record||!agentAvailable)throw Error('Inspect a readable record first');
      const report=await post({action:'knowledge-draft',authority:inputs.authority.value,record:inputs.record.value,
        collection:inputs.collection.value,instruction:inputs.agentInstruction.value,...(nativeDataProfile?{nativeData:true}:{})},signal,'/api/edit');
      ensureCurrent();
      if(!['governed-authoring-draft/v1','governed-authoring-draft/v2'].includes(report?.format)||report.state!=='draft-only'||report.committed!==false||report.proposalCreated!==false||
        report.executionAuthorized!==false||report.basis.authority!==inputs.authority.value||report.basis.record!==selectedRecord.record.id||
        report.basis.collection!==selectedRecord.record.collection||report.basis.revision!==selectedRecord.revision||
        report.basis.principal!==principal||report.writer!=='record.patch-propose')throw Error('Draft selection changed');
      if(report.format==='governed-authoring-draft/v2'&&report.basis.dataSchemaSha256!==nativeDataProfile?.sha256)throw Error('Native data schema changed');
      for(const input of nativeDataInputs.values())input.value=input.dataset.initialValue;inputs.nativeDataSet.value='';inputs.nativeDataRemove.value='';
      inputs.nativePatch.value=JSON.stringify(report.patch,null,2);
      draftView.replaceChildren(node('h3','Unaccepted author-agent draft'),node('p',report.explanation),
        node('p','Owning contract: '+report.owner.contract+' · authority: '+report.owner.authority),
        node('p','Review the correction, enter your reason and evidence, then use Propose change. Independent native review and explicit application still follow.'));
      proposeButton.disabled=false;
    }));
    const proposeButton=button(r,'proposal-propose','Propose change',()=>task('Preparing a native proposal…',true,async call=>{
      if(!inputs.reason.value.trim()||!inputs.evidence.value.trim()||!inputs.record.value.trim())throw Error('Record, reason and evidence are required');
      const collection=description.collections.find(value=>value.id===inputs.collection.value);if(!collection)throw Error('Select a collection');
      let result;
      if(selectedRecord?.record){
        const shared={record:selectedRecord.record.id,expectedRevision:selectedRecord.revision,
          requestId:crypto.randomUUID(),reason:inputs.reason.value,evidence:[inputs.evidence.value]};
        const advanced=inputs.nativePatch.value.trim(),patch={title:inputs.title.value,text:inputs.text.value};
        let relationshipChange=false;
        if(!advanced)for(const [operation,kind,target] of [['addRelations','relationAddType','relationAddTarget'],['removeRelations','relationRemoveType','relationRemoveTarget']]){
          if(inputs[kind].value||inputs[target].value.trim()){
            if(!inputs[kind].value||!inputs[target].value.trim())throw Error('Select the declared relationship and its target');
            patch[operation]=[{rel:inputs[kind].value,target:inputs[target].value.trim()}];relationshipChange=true;
          }
        }
        const dataWire=nativeDataChanges(),correction=advanced?JSON.parse(advanced):patch;
        if(dataWire&&Object.hasOwn(correction,'dataPatchWire'))throw Error('Choose one domain-data correction surface');
        if(dataWire)correction.dataPatchWire=dataWire;
        if(Object.hasOwn(correction,'dataPatchWire')){
          if(!nativeDataProfile)throw Error('Inspect the current native data schema first');
          result=await call('record.patch-propose',{...shared,patch:correction,expectedDataSchemaSha256:nativeDataProfile.sha256},'v12');
        }else result=await call('record.patch-propose',advanced?{...shared,patch:correction}:
          relationshipChange?{...shared,patch}:{...shared,title:inputs.title.value,text:inputs.text.value});
      }else{
        if(inputs.nativePatch.value.trim())throw Error('Advanced corrections require an existing inspected record');
        const value={id:inputs.record.value,collection:collection.id,kind:collection.kind,
          content:{title:inputs.title.value,text:inputs.text.value},relations:[]};
        const request={id:crypto.randomUUID(),record:value.id,resource:collection.resource,mutation:'create',expectedRevision:null,
          reason:inputs.reason.value,evidence:[inputs.evidence.value],sourceResource:null};
        result=await call('proposal.propose',{request,record:value});
      }
      inputs.proposal.value=result.proposal;
      clearQueue();
      proposal=await call('proposal.inspect',{proposal:result.proposal});renderProposal();show('review');
    }));
    for(const name of ['title','text','relationAddType','relationAddTarget','relationRemoveType','relationRemoveTarget'])inputs[name].addEventListener('input',()=>{
      inputs.nativePatch.value='';draftView.replaceChildren();
    });
    const v=panels.review;
    field(v,'reviewCollection','Proposal collection',{type:'select'});
    const proposalList=output(v,'Proposal queue');
    async function discoverProposals(cursor=null){
      return task('Loading readable proposals…',false,async call=>{
        proposal=null;proposalView.replaceChildren();inputs.confirmCommit.checked=false;reviewAvailability();
        proposalPage=await call('proposal.list',{collections:[inputs.reviewCollection.value],limit:25,cursor});
        proposalList.replaceChildren(node('h3','Native proposal queue'));
        proposalList.append(node('p',proposalPage.visibleTotal+' readable proposals in this collection. Inspect a proposal before deciding.'));
        const list=node('ul');list.className='review-selection';proposalList.append(list);
        for(const row of proposalPage.rows){
          const item=node('li');item.append(node('span',(row.title||row.record)+' · '+row.lifecycle.state+(row.expired?' · expired':'')+' '));
          const select=node('button','Inspect proposal');select.type='button';select.dataset.proposal=row.proposal;
          select.onclick=()=>{if(controller)return;inputs.proposal.value=row.proposal;inputs.proposal.dispatchEvent(new Event('input'));loadProposal.click();};
          item.append(select);list.append(item);
        }
        if(!proposalPage.rows.length)proposalList.append(node('p','No readable proposals in this selection.'));
        nextProposals.disabled=!proposalPage.nextCursor;
      });
    }
    const listProposals=button(v,'proposal-list','Browse proposals',()=>discoverProposals());
    const nextProposals=button(v,'proposal-next','Next proposals',()=>discoverProposals(proposalPage?.nextCursor));
    field(v,'proposal','Proposal ID');field(v,'reviewReason','Review reason');
    const proposalView=output(v,'Proposal inspection');
    const nativeRecoveryView=output(v,'Pending native request');
    const nativeRecover=button(v,'proposal-reconcile','Inspect pending request',()=>task('Reconciling the original native request…',false,async call=>{
      const pending=nativeAttempt||(uncertain?.kind==='native'?uncertain:null)||pendingNative;
      if(!pending)throw Error('No native request is pending');
      if(pending.authority!==inputs.authority.value||pending.principal!==principal||pending.binding!==capabilities?.binding)throw Error('Restore the original writer before recovery');
      let observed;
      const known=pending.proposalId||pending.proposal;
      if(known)observed=await call('proposal.inspect',{proposal:known});
      else{
        const result=await call('proposal.reconcile',{record:pending.record,requestId:pending.requestId},'v14');
        if(result.state!=='found'){
          renderNativePending('No proposal is visible yet. The original request may still be in flight; do not submit another change.');return;
        }
        observed=result.inspection;
      }
      resolveNativeObservation(observed);
      proposal=observed;inputs.proposal.value=observed.proposal.id;renderProposal();show('review');
    }));
    function nativeOpen(value){return !!value&&!['rejected','withdrawn','committed','committed-unattributed'].includes(value.lifecycle?.state);}
    function pendingOwner(){
      const groupSettled=Array.isArray(groupStatuses?.destinations)&&groupStatuses.destinations.length>0&&groupStatuses.destinations.every(row=>row.state==='published');
      return !!((controller&&activeWrite)||uncertain||nativeAttempt||pendingNative||pendingFile||fileAttempt||nativeOpen(proposal)||(fileProposal&&fileProposal.published!==true)||(!groupSettled&&(groupRequestId||groupProposal)));
    }
    function renderNativePending(message=''){
      const pending=nativeAttempt||(uncertain?.kind==='native'?uncertain:null)||pendingNative;
      nativeRecoveryView.replaceChildren();nativeRecoveryView.hidden=!pending;
      nativeRecover.hidden=!pending;
      if(!pending){nativeRecover.disabled=true;return;}
      nativeRecoveryView.append(node('h3','Original native request retained'),node('p',message||'Keep this writer selected until the original proposal has been inspected and settled.'),
        node('p','Record: '+(pending.record||'Inspect the retained proposal')+' · Request: '+(pending.requestId||pending.proposal||pending.proposalId||'known operation')),
        node('pre',JSON.stringify(pending.arguments,null,2)));
      const operation=(pending.proposalId||pending.proposal)?'proposal.inspect':'proposal.reconcile';
      nativeRecover.disabled=!capabilities?.operations.includes(operation);
      if(nativeRecover.disabled)nativeRecoveryView.append(node('p','This registration does not offer the required recovery read. Keep the retained request for the operator; do not create a replacement.'));
    }
    function clearUncertainty(kind,identity){
      if(uncertain?.kind===kind&&uncertain.authority===inputs.authority.value&&uncertain.principal===principal&&uncertain.binding===capabilities?.binding&&[uncertain.requestId,uncertain.proposal,uncertain.proposalId].includes(identity))uncertain=null;
    }
    function resolveFileObservation(value){
      if(!uncertain||uncertain.authority!==inputs.authority.value||uncertain.principal!==principal||uncertain.binding!==capabilities?.binding)return;
      const id=value?.id;
      if(uncertain.kind==='file'&&[uncertain.requestId,uncertain.proposal].includes(id)){
        const complete=(['file.propose','file.propose-binary'].includes(uncertain.operation))||
          (uncertain.operation==='file.review'&&value.reviewers?.includes(uncertain.principal))||
          (uncertain.operation==='file.publish'&&value.published===true);
        if(complete)uncertain=null;
      }else if(uncertain.kind==='group'&&[uncertain.requestId,uncertain.proposal].includes(id)){
        if(['file.group.propose','file.group.propose-binary'].includes(uncertain.operation)||
          (uncertain.operation==='file.group.review'&&value.reviewers?.includes(uncertain.principal)))uncertain=null;
      }
    }
    function resolveNativeObservation(observed){
      if(!observed?.proposal?.request||!observed.lifecycle)throw Error('Invalid recovered proposal');
      const value=observed.proposal,pending=nativeAttempt;
      pendingNative=nativeOpen(observed)?{proposalId:value.id,record:value.request.record,requestId:value.request.id,
        authority:inputs.authority.value,principal,binding:capabilities?.binding,arguments:{proposal:value.id}}:null;
      if(pending&&value.actor===pending.principal&&value.contract===pending.binding&&value.request.id===pending.requestId&&value.request.record===pending.record){
        pending.proposalId=value.id;
        if(uncertain?.kind==='native'&&['proposal.propose','record.patch-propose'].includes(uncertain.operation))uncertain=null;
        nativeAttempt=null;
      }
      if(uncertain?.kind==='native'&&uncertain.proposal===value.id){
        const state=observed.lifecycle.state;
        const reflected=!nativeOpen(observed)||(uncertain.operation==='proposal.review'&&state==='approved')||
          (uncertain.operation==='proposal.dispose'&&state===({reject:'rejected',defer:'deferred',withdraw:'withdrawn'}[uncertain.arguments.action]));
        if(reflected)uncertain=null;
      }
      renderNativePending();
    }
    const loadProposal=button(v,'proposal-inspect','Inspect proposal',()=>task('Loading the current proposal…',false,async call=>{
      proposal=await call('proposal.inspect',{proposal:inputs.proposal.value});resolveNativeObservation(proposal);renderProposal();
    }));
    const decisions={};
    for(const [action,label] of [['approve','Approve'],['reject','Reject'],['defer','Defer'],['withdraw','Withdraw']]) {
      decisions[action]=button(v,'proposal-'+action,label,()=>task('Recording the proposal decision…',true,async call=>{
        if(!proposal||!inputs.reviewReason.value.trim())throw Error('Inspect the proposal and provide a review reason');
        const arguments_={proposal:proposal.proposal.id,expectedProposalSha256:proposal.proposalSha256,reason:inputs.reviewReason.value};
        await call(action==='approve'?'proposal.review':'proposal.dispose',action==='approve'?arguments_:{...arguments_,action});
        clearQueue();
        proposal=await call('proposal.inspect',{proposal:inputs.proposal.value});resolveNativeObservation(proposal);renderProposal();
      }));
    }
    field(v,'confirmCommit','Apply this change to the authority',{type:'checkbox'});
    const commitButton=button(v,'proposal-commit','Apply change',()=>task('Applying the selected proposal…',true,async call=>{
      if(!proposal||!inputs.confirmCommit.checked)throw Error('Confirm the inspected change before applying');
      const receipt=await call('proposal.commit',{proposal:proposal.proposal.id,expectedProposalSha256:proposal.proposalSha256});
      clearQueue();
      display(proposalView,'Committed change',wires.get(receipt));proposal=null;inputs.confirmCommit.checked=false;reviewAvailability();
    }));
    function reviewAvailability() {
      const state=proposal?.lifecycle.state,open=!!proposal&&!['rejected','withdrawn','committed','committed-unattributed'].includes(state);
      for(const [action,control] of Object.entries(decisions))control.disabled=!open||(action==='approve'&&proposal.expired);
      commitButton.disabled=!open||state==='deferred'||proposal.expired;
      syncCapabilities();
    }
    function clearQueue(){proposalPage=null;proposalList.replaceChildren();nextProposals.disabled=true;}
    function renderProposal() {
      inputs.reviewCollection.value=proposal.proposal.record?.collection||proposal.current?.record?.collection||inputs.reviewCollection.value;
      proposalView.replaceChildren(node('h3','Proposal — '+proposal.lifecycle.state));
      global.KBReviewCards.facts(proposalView,[['Mutation',proposal.proposal.request.mutation],['Reason',proposal.proposal.request.reason],['Change evidence',proposal.proposal.request.evidence],['Expired',proposal.expired]]);
      const comparison=node('div');comparison.className='review-comparison';proposalView.append(comparison);
      global.KBReviewCards.record(comparison,proposal.current?.record,{title:'Before',revision:proposal.current?.revision});
      global.KBReviewCards.record(comparison,proposal.proposal.record,{title:'Proposed',proposed:true,revision:proposal.proposal.request.expectedRevision});
      if(proposal.current?.record?.content?.data!==undefined||proposal.proposal.record?.content?.data!==undefined){
        const bounds={maxBytes:ceiling,maxNodes:65536,maxDepth:80},parts=nativeObjectWires(wires.get(proposal),bounds),dataComparison=node('section');
        dataComparison.setAttribute('aria-label','Exact domain-data comparison');
        dataComparison.append(node('h3','Domain-data review'),node('p','Compare these exact native values before independently reviewing or applying this proposal. Unmentioned fields are retained.'));
        for(const [label,key] of [['Before','current'],['Proposed','proposal']]){
          const record=parts[key]&&parts[key]!=='null'?nativeObjectWires(parts[key],bounds).record:null;
          const content=record&&record!=='null'?nativeObjectWires(record,bounds).content:null;
          const data=content?nativeObjectWires(content,bounds).data:null;
          dataComparison.append(node('h4',label),node('pre',data||'No domain data in this observation.'));
        }
        proposalView.append(dataComparison);
      }
      global.KBReviewCards.details(proposalView,'Exact proposal and lifecycle',wires.get(proposal));
      inputs.confirmCommit.checked=false;reviewAvailability();
    }
    const p=panels.publish;field(p,'consumer','Registered consumer');const publicationView=output(p,'Publication preview');
    const previewPublication=button(p,'publication-preview','Preview publication',()=>task('Previewing the selected publication…',false,async call=>{
      publication=await call('publication.preview',{consumer:inputs.consumer.value});
      display(publicationView,'Selected publication',{consumer:publication.consumer,target:publication.target,
        records:publication.payload.graph.nodes.length,relationships:publication.payload.graph.edges.length,projectionSha256:publication.projectionSha256});
      publishButton.disabled=false;
    }));
    const publishButton=button(p,'publication-deliver','Publish selected view',()=>task('Publishing the selected view…',true,async call=>{
      if(!publication)throw Error('Preview the publication first');
      const receipt=await call('publication.deliver',{consumer:inputs.consumer.value,expectedProjectionSha256:publication.projectionSha256});
      display(publicationView,'Publication acknowledged',receipt);publication=null;publishButton.disabled=true;
    }));
    const t=panels.transfer;
    t.append(node('p','Export the live records you can currently read. History, pending proposals and external source files are excluded. Receiving tools still apply their own permissions.'));
    field(t,'transferPurpose','Purpose',{type:'select'});
    for(const [value,label] of [['analysis','Analysis'],['interchange','Interchange']])inputs.transferPurpose.append(new Option(label,value));
    field(t,'transferFormat','Format',{type:'select'});
    for(const [value,label] of [['brain-exchange/v1','Exchange archive — retains selected graph metadata'],['mimwell-kg/v1','Mimwell graph']])inputs.transferFormat.append(new Option(label,value));
    const transferView=output(t,'Export preview');
    const previewTransfer=button(t,'transfer-preview','Preview export',()=>task('Computing the selected export…',false,async call=>{
      transfer=null;inputs.acknowledgeLosses.checked=false;downloadTransfer.disabled=true;
      transfer=await call('transfer.preview',{purpose:inputs.transferPurpose.value,targetFormat:inputs.transferFormat.value});
      display(transferView,'Export selection',{purpose:transfer.purpose,format:transfer.targetFormat,records:transfer.records,
        relationships:transfer.relationships,bytes:transfer.artifact.bytes,scope:transfer.scope,losses:transfer.report.losses,
        history:transfer.report.history,sourceRevision:transfer.sourceRevision});
      transferView.append(node('p',transfer.report.losses.length?'Review the listed omissions before downloading.':'No additional projection losses. The exclusions above still apply.'));
    }));
    field(t,'acknowledgeLosses','I reviewed the scope and omissions for this export',{type:'checkbox'});
    const downloadTransfer=button(t,'transfer-download','Download reviewed export',()=>task('Checking the reviewed export…',false,async (call,ensureCurrent)=>{
      const selected=transfer;
      if(!selected||!inputs.acknowledgeLosses.checked)throw Error('Review and acknowledge this export first');
      const result=await call('transfer.download',{purpose:selected.purpose,targetFormat:selected.targetFormat,
        expectedPreviewSha256:selected.previewSha256,acknowledgedLossesSha256:selected.lossesSha256});
      if(result.format!=='knowledge-transfer-download/v1'||!same(result.preview,selected)||
        result.acknowledgedLossesSha256!==selected.lossesSha256||typeof result.artifactWire!=='string')throw Error('Export selection changed');
      const bytes=new TextEncoder().encode(result.artifactWire);
      const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('');
      ensureCurrent();
      if(transfer!==selected||document.hidden||!inputs.acknowledgeLosses.checked||controller?.signal.aborted||
        digest!==selected.artifact.sha256||bytes.length!==selected.artifact.bytes||bytes.length>524288||
        !['brain-exchange.json','brain-graph.json'].includes(selected.artifact.filename))throw Error('Export bytes changed');
      const url=URL.createObjectURL(new Blob([bytes],{type:'application/json'})),link=node('a');
      try{link.href=url;link.download=selected.artifact.filename;link.hidden=true;host.append(link);link.click();}
      finally{link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);}
      transfer=null;inputs.acknowledgeLosses.checked=false;downloadTransfer.disabled=true;
      transferView.append(node('p','Reviewed export downloaded. Preview again for another download.'));
    }));
    inputs.acknowledgeLosses.addEventListener('change',()=>{
      if(controller&&!inputs.acknowledgeLosses.checked)invalidate('Export acknowledgement cleared. Preview again.');
      downloadTransfer.disabled=!transfer||!inputs.acknowledgeLosses.checked;
      syncCapabilities();
    });
    const f=panels.files;
    f.append(node('p','Edit a host-registered source through its declared writer and content policy. Opaque binary assets and fixed two-to-four destination groups are supported when the host registers them. A different host identity reviews each proposal; each destination creates only a local review branch. No default branch or remote service is updated. If a response is interrupted, inspect its proposal and destination status before retrying.'));
    const fileView=output(f,'Registered file source');
    const inspectFile=button(f,'file-inspect','Inspect registered source',()=>task('Inspecting the registered file source…',false,async call=>{
      resetFileRecord();
      fileSource=await call('file.inspect',{});fileProposal=null;fileHistory=null;
      const binary=fileSource.writer==='binary-commit';
      inputs.fileDocument.parentElement.hidden=binary;inputs.fileAsset.parentElement.hidden=!binary;
      inputs.fileDocument.value=binary?'':fileSource.documentWire;inputs.fileAsset.value='';
      display(fileView,'Registered source',fileSource);
      fileHistoryButton.disabled=!capabilities?.operations.includes('file.history');
      fileProposeButton.disabled=!capabilities?.operations.includes('file.propose');
    }));
    const fileRecordSection=node('section');fileRecordSection.setAttribute('aria-label','Selected JSON record correction');f.append(fileRecordSection);
    fileRecordSection.append(node('h3','Correct one JSON record'),node('p','This optional editor uses fields from the registered source schema. Form fields, JSON corrections and agent drafts use the same file proposal and independent review. It does not edit ontology declarations. Manual whole-file and asset editing remain below.'));
    field(fileRecordSection,'fileRecordIndex','Record position (starting at zero)',{type:'number',value:'0'});
    inputs.fileRecordIndex.min='0';inputs.fileRecordIndex.max='65535';inputs.fileRecordIndex.step='1';
    const fileRecordView=output(fileRecordSection,'Selected record and source');
    const fileRecordForm=node('fieldset');fileRecordForm.append(node('legend','Declared record fields'));fileRecordSection.append(fileRecordForm);
    field(fileRecordSection,'fileCorrection','Advanced selected-field correction (JSON)',{type:'textarea'});
    if(jsonValues)inputs.fileCorrection.maxLength=131072;
    field(fileRecordSection,'fileAgentInstruction','Ask the author agent about this record',{type:'textarea'});
    const fileDraftView=output(fileRecordSection,'Unaccepted registered-file agent draft');
    function recordIndex(){
      const value=inputs.fileRecordIndex.value;if(!/^(0|[1-9][0-9]{0,4})$/.test(value)||Number(value)>65535)throw Error('Select a bounded record position');
      return Number(value);
    }
    function resetFileRecord(){
      if(jsonValues)fileValuePreview=null;
      fileProfile=null;fileProfileSha=null;fileRecordInputs.clear();
      fileRecordForm.replaceChildren(node('legend','Declared record fields'));fileRecordView.replaceChildren();fileDraftView.replaceChildren();
      inputs.fileCorrection.value='';inputs.fileAgentInstruction.value='';
    }
    function syncFileRecord(){
      const json=fileSource?.writer==='json-commit',mayInspect=capabilities?.operations.includes('file.inspect')===true;
      const mayPropose=capabilities?.operations.includes('file.propose')===true;
      inspectFileRecord.disabled=!json||!mayInspect;
      fileRecordPropose.disabled=!fileProfile||!mayPropose;
      if(jsonValues){fileRecordPropose.disabled=fileRecordPropose.disabled||!fileValuePreview;if(fileValuePreviewButton)fileValuePreviewButton.disabled=!fileProfile||!mayInspect;}
      fileAgentDraft.disabled=!fileProfile||!mayPropose||!agentAvailable;
      inputs.fileRecordIndex.disabled=!json||!mayInspect;
      for(const input of fileRecordInputs.values())input.disabled=!mayPropose;
      inputs.fileCorrection.disabled=!fileProfile||!mayPropose;inputs.fileAgentInstruction.disabled=!fileProfile||!mayPropose||!agentAvailable;
    }
    function fileEditingChanged(){
      if(jsonValues){fileValuePreview=null;syncFileRecord();}
      if(!controller)return;
      if(activeWrite){
        invalidate('File proposal may have completed. Inspect the uncertain proposal before continuing.');
        if(fileAttempt)fileReconcile.disabled=false;
      }else{
        interrupt();host.removeAttribute('aria-busy');status.textContent=messageWithUncertainty('Draft selection changed. Inspect before continuing.');
      }
      syncCapabilities();
    }
    function selectedFileFields(){
      if(!fileProfile)throw Error('Inspect the current selected record first');
      if(jsonValues)return jsonValues.collect(fileProfile,fileRecordInputs,inputs.fileCorrection.value);
      let fields;
      if(inputs.fileCorrection.value.trim())fields=JSON.parse(inputs.fileCorrection.value);
      else{
        fields=Object.create(null);const original=JSON.parse(fileProfile.recordWire);
        for(const [name,input] of fileRecordInputs){
          if(input.value===input.dataset.initialValue)continue;
          const value=fileProfile.fields[name].type==='array'?JSON.parse(input.value):input.value;
          if(!Object.hasOwn(original,name)||!same(original[name],value))fields[name]=value;
        }
      }
      if(!fields||typeof fields!=='object'||Array.isArray(fields)||!Object.keys(fields).length||Object.keys(fields).length>64)throw Error('Enter declared field corrections');
      for(const [name,value] of Object.entries(fields)){
        if(!Object.hasOwn(fileProfile.fields,name))throw Error('Correction includes an undeclared field');
        const type=fileProfile.fields[name].type;
        if(type==='string'?typeof value!=='string'||value.length>65536:!Array.isArray(value)||value.length>256||value.some(x=>typeof x!=='string'||x.length>65536))throw Error('Use bounded text or text-array fields');
      }
      if(new TextEncoder().encode(JSON.stringify(fields)).length>131072)throw Error('Correction too large');
      return fields;
    }
    const inspectFileRecord=button(fileRecordSection,'file-record-inspect','Inspect selected record',()=>task('Loading the current registered JSON record…',false,async (call,ensureCurrent)=>{
      if(fileSource?.writer!=='json-commit')throw Error('Inspect a registered JSON source first');
      resetFileRecord();
      if(jsonValues){
        await call('authority.inspect',{},'v11');
        if(!capabilities?.fileRecordVersions?.includes('v11'))throw Error('Exact JSON value editing is unavailable');
        const loaded=await call('file.inspect',{recordIndex:recordIndex()},'v11');
        jsonValues.profile(loaded,fileSource,capabilities.binding,recordIndex());
        if(await jsonValues.sha(loaded.schemaWire)!==loaded.sourceSchemaSha256||await jsonValues.sha(loaded.recordWire)!==loaded.recordSha256)throw Error('Selected JSON bytes changed');
        const loadedSha=await jsonValues.sha(wires.get(loaded));ensureCurrent();
        fileProfile=loaded;fileProfileSha=loadedSha;
        jsonValues.render(loaded,fileRecordView,fileRecordForm,fileRecordInputs,()=>{fileEditingChanged();fileDraftView.replaceChildren();});return;
      }
      await call('authority.inspect',{},'v10');
      if(!capabilities?.fileRecordVersions?.includes('v10'))throw Error('Typed file corrections are unavailable');
      const profile=await call('file.inspect',{recordIndex:recordIndex()},'v10');
      if(profile.format!=='registered-json-record-edit/v1'||profile.writer!=='json-commit'||profile.sourceRevision!==fileSource.revision||
         profile.sourcePath!==fileSource.path||profile.selectionSha256!==capabilities.binding||profile.recordIndex!==recordIndex()||
         !profile.fields||typeof profile.fields!=='object'||Array.isArray(profile.fields)||Object.keys(profile.fields).length>64)throw Error('Source changed; inspect it again');
      const original=JSON.parse(profile.recordWire);fileProfile=profile;
      fileProfileSha=[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(wires.get(profile))))].map(x=>x.toString(16).padStart(2,'0')).join('');
      fileRecordView.append(node('p','Source: '+profile.sourcePath+' · record '+profile.recordIndex+' · revision '+profile.sourceRevision),node('pre',profile.recordWire));
      for(const [name,declaration] of Object.entries(profile.fields)){
        const wrap=node('label',name),input=node('textarea');input.rows=2;input.maxLength=65536;input.dataset.fileField=name;
        input.value=declaration.type==='array'?JSON.stringify(original[name]??[]):original[name]??'';input.dataset.initialValue=input.value;
        input.addEventListener('input',()=>{fileEditingChanged();fileDraftView.replaceChildren();});
        wrap.append(input);fileRecordForm.append(wrap);fileRecordInputs.set(name,input);
      }
    }));
    if(jsonValues)fileValuePreviewButton=button(fileRecordSection,'file-record-value-preview','Preview JSON values against registered schema',()=>task('Validating selected JSON values…',false,async call=>{
      if(!fileProfile)throw Error('Inspect the selected JSON record first');
      fileValuePreview=null;const fieldWires=selectedFileFields();
      const preview=await call('file.inspect',{recordIndex:fileProfile.recordIndex,expectedRevision:fileProfile.sourceRevision,
        expectedSelectionSha256:fileProfile.selectionSha256,expectedRecordSha256:fileProfile.recordSha256,fieldWires},'v11');
      jsonValues.preview(preview,fileProfile,fieldWires);
      fileValuePreview={fieldWires,profileSha256:fileProfileSha};
      fileDraftView.replaceChildren(node('h3','Schema-validated JSON value preview'),node('pre',preview.beforeRecordWire),node('pre',preview.afterRecordWire),node('p','No proposal or review was created. Inspect this change and provide a reason before proposing.'));
    }));
    const fileAgentDraft=button(fileRecordSection,'file-record-agent','Draft selected field corrections',()=>task('Drafting against the current registered JSON source…',false,async (call,ensureCurrent,signal)=>{
      if(!fileProfile||!agentAvailable||recordIndex()!==fileProfile.recordIndex)throw Error('Inspect a selected JSON record first');
      if(jsonValues){
        fileValuePreview=null;const draft=await post({action:'knowledge-file-json-draft',authority:inputs.authority.value,recordIndex:fileProfile.recordIndex,instruction:inputs.fileAgentInstruction.value},signal,'/api/edit');ensureCurrent();
        const b=draft?.basis;if(draft.format!=='registered-json-values-draft/v1'||draft.state!=='draft-only'||draft.committed!==false||draft.proposalCreated!==false||draft.executionAuthorized!==false||draft.writer!=='file.propose'||b?.authority!==inputs.authority.value||b.principal!==principal||b.binding!==fileProfile.selectionSha256||b.sourceRevision!==fileProfile.sourceRevision||b.sourceSchemaSha256!==fileProfile.sourceSchemaSha256||b.recordIndex!==fileProfile.recordIndex||b.recordSha256!==fileProfile.recordSha256||b.profileSha256!==fileProfileSha||typeof draft.previewWire!=='string'||await jsonValues.sha(draft.previewWire)!==draft.previewSha256)throw Error('JSON draft selection changed');
        ensureCurrent();jsonValues.preview(JSON.parse(draft.previewWire),fileProfile,draft.fieldWires);
        inputs.fileCorrection.value=jsonValues.objectWire(draft.fieldWires);selectedFileFields();
        fileDraftView.replaceChildren(node('h3','Unaccepted JSON value draft'),node('p',draft.explanation),node('p','Review the exact values, then request the registered-schema preview before proposing. No record or source proposal was created.'));return;
      }
      const report=await post({action:'knowledge-file-draft',authority:inputs.authority.value,recordIndex:fileProfile.recordIndex,instruction:inputs.fileAgentInstruction.value},signal,'/api/edit');
      ensureCurrent();
      const basis=report?.basis;
      if(report.format!=='registered-file-authoring-draft/v1'||report.state!=='draft-only'||report.committed!==false||report.proposalCreated!==false||report.executionAuthorized!==false||
         report.writer!=='file.propose'||basis?.authority!==inputs.authority.value||basis.principal!==principal||basis.binding!==fileProfile.selectionSha256||
         basis.sourceRevision!==fileProfile.sourceRevision||basis.sourceSchemaSha256!==fileProfile.sourceSchemaSha256||basis.recordIndex!==fileProfile.recordIndex||
         basis.recordSha256!==fileProfile.recordSha256||basis.profileSha256!==fileProfileSha)throw Error('Draft selection changed');
      inputs.fileCorrection.value=JSON.stringify(report.fields,null,2);selectedFileFields();
      fileDraftView.append(node('h3','Unaccepted file draft'),node('p',report.explanation),node('p','Review the field corrections and reason, then create a file proposal. Independent review and the local review branch still follow.'));
    }));
    const fileRecordPropose=button(fileRecordSection,'file-record-propose','Propose selected record correction',()=>task('Preparing a registered JSON file proposal…',true,async call=>{
      if(fileAttempt)throw Error('Reconcile the earlier file proposal before creating another');
      if(!fileProfile||recordIndex()!==fileProfile.recordIndex||!inputs.fileReason.value.trim())throw Error('Inspect a record and provide a reason');
      if(jsonValues){
        const fieldWires=selectedFileFields();
        if(!fileValuePreview||fileValuePreview.profileSha256!==fileProfileSha||!same(fileValuePreview.fieldWires,fieldWires))throw Error('Preview these exact JSON values before proposing');
        fileAttempt={id:crypto.randomUUID(),revision:fileProfile.sourceRevision};
        fileProposal=await call('file.propose',{expectedRevision:fileAttempt.revision,expectedSelectionSha256:fileProfile.selectionSha256,recordIndex:fileProfile.recordIndex,expectedRecordSha256:fileProfile.recordSha256,fieldWires,requestId:fileAttempt.id,reason:inputs.fileReason.value},'v11');
        fileAttempt=null;fileValuePreview=null;inputs.fileProposalId.value=fileProposal.id;display(fileView,'Proposed file change',fileProposal);fileProposalInspect.disabled=false;return;
      }
      const fields=selectedFileFields();
      fileAttempt={id:crypto.randomUUID(),revision:fileProfile.sourceRevision};
      fileProposal=await call('file.propose',{expectedRevision:fileAttempt.revision,expectedSelectionSha256:fileProfile.selectionSha256,
        recordIndex:fileProfile.recordIndex,expectedRecordSha256:fileProfile.recordSha256,fields,requestId:fileAttempt.id,reason:inputs.fileReason.value},'v10');
      fileAttempt=null;inputs.fileProposalId.value=fileProposal.id;display(fileView,'Proposed file change',fileProposal);fileProposalInspect.disabled=false;
    }));
    inputs.fileRecordIndex.addEventListener('input',()=>{fileEditingChanged();resetFileRecord();syncFileRecord();});
    for(const name of ['fileCorrection','fileAgentInstruction'])inputs[name].addEventListener('input',()=>{fileEditingChanged();fileDraftView.replaceChildren();});
    const fileHistoryButton=button(f,'file-history','Browse source history',()=>task('Loading source history…',false,async call=>{
      if(!fileSource)throw Error('Inspect the registered source first');
      fileHistory=await call('file.history',{limit:25});
      display(fileView,'Source history',fileHistory);
    }));
    field(f,'fileDocument','Proposed file content',{type:'textarea'});
    field(f,'fileAsset','Opaque binary asset to propose',{type:'file'});
    inputs.fileAsset.parentElement.hidden=true;
    field(f,'fileReason','Reason for file change');
    field(f,'fileProposalId','File proposal ID');
    inputs.fileProposalId.addEventListener('input',()=>{
      if(fileProposal&&inputs.fileProposalId.value.trim()!==fileProposal.id){
        fileProposal=null;fileView.replaceChildren();fileReview.disabled=true;filePublish.disabled=true;
      }
      fileProposalInspect.disabled=!capabilities?.operations.includes('file.proposal-inspect')||!inputs.fileProposalId.value.trim();
    });
    const fileProposeButton=button(f,'file-propose','Create review proposal',()=>task('Creating a schema-checked file proposal…',true,async call=>{
      if(!fileSource||!inputs.fileReason.value.trim())throw Error('Inspect the source and provide a reason');
      if(fileSource.writer==='binary-commit'){
        const file=inputs.fileAsset.files?.[0];if(!file)throw Error('Choose one bounded binary asset');
        if(file.size>524288)throw Error('Binary asset exceeds the 512 KiB limit');
        const bytes=new Uint8Array(await file.arrayBuffer());let binary='';
        for(let offset=0;offset<bytes.length;offset+=0x8000)binary+=String.fromCharCode(...bytes.subarray(offset,offset+0x8000));
        fileAttempt={id:crypto.randomUUID(),revision:fileSource.revision};
        fileProposal=await call('file.propose-binary',{expectedRevision:fileAttempt.revision,
          requestId:fileAttempt.id,reason:inputs.fileReason.value,contentBase64:btoa(binary)});
      }else{
        fileAttempt={id:crypto.randomUUID(),revision:fileSource.revision};
        fileProposal=await call('file.propose',{expectedRevision:fileAttempt.revision,
          requestId:fileAttempt.id,reason:inputs.fileReason.value,documentWire:inputs.fileDocument.value});
      }
      fileAttempt=null;inputs.fileProposalId.value=fileProposal.id;
      display(fileView,'Proposed file change',fileProposal);fileProposalInspect.disabled=false;
    }));
    const fileReconcile=button(f,'file-reconcile','Inspect uncertain proposal',()=>task('Checking the existing file proposal…',false,async call=>{
      if(!fileAttempt)throw Error('No uncertain file proposal is available');
      fileProposal=await call('file.proposal-inspect',{proposal:fileAttempt.id});fileAttempt=null;resolveFileObservation(fileProposal);
      inputs.fileProposalId.value=fileProposal.id;
      display(fileView,'Reconciled proposal',fileProposal);fileProposalInspect.disabled=false;
    }));
    const fileProposalInspect=button(f,'file-proposal-inspect','Inspect proposal',()=>task('Inspecting the current file proposal…',false,async call=>{
      const id=inputs.fileProposalId.value.trim();
      if(!id)throw Error('Enter a file proposal ID first');
      fileProposal=await call('file.proposal-inspect',{proposal:id});display(fileView,'Current proposal',fileProposal);
      fileReview.disabled=!capabilities?.operations.includes('file.review');
      filePublish.disabled=!capabilities?.operations.includes('file.publish')||fileProposal.stale!==false||!Array.isArray(fileProposal.reviewers)||fileProposal.reviewers.length===0;
    }));
    field(f,'fileReviewReason','Independent review reason');
    const fileReview=button(f,'file-review','Review proposal',()=>task('Recording the independent review…',true,async call=>{
      if(!fileProposal||!inputs.fileReviewReason.value.trim())throw Error('Inspect the proposal and provide a review reason');
      await call('file.review',{proposal:fileProposal.id,expectedProposalSha256:fileProposal.proposalSha256,
        reason:inputs.fileReviewReason.value});
      fileProposal=await call('file.proposal-inspect',{proposal:fileProposal.id});display(fileView,'Reviewed proposal',fileProposal);
      filePublish.disabled=!capabilities?.operations.includes('file.publish');
    }));
    const filePublish=button(f,'file-publish','Create local review branch',()=>task('Publishing the reviewed proposal to a local review branch…',true,async call=>{
      if(!fileProposal)throw Error('Inspect and independently review the proposal first');
      const receipt=await call('file.publish',{proposal:fileProposal.id,expectedProposalSha256:fileProposal.proposalSha256});
      display(fileView,'Local review branch created',receipt);fileProposal=null;filePublish.disabled=true;fileProposalInspect.disabled=true;
    }));
    const groupView=output(f,'Registered publication group');
    let groupSnapshot=null,groupProposal=null,groupRequestId=null,groupStatuses=[];
    const groupInspect=button(f,'file-group-inspect','Inspect registered publication group',()=>task('Inspecting all registered destinations…',false,async call=>{
      groupSnapshot=await call('file.group.inspect',{});groupProposal=null;groupStatuses=[];
      const binary=groupSnapshot.writer==='binary-commit';
      inputs.fileGroupDocument.parentElement.hidden=binary;inputs.fileGroupAsset.parentElement.hidden=!binary;
      display(groupView,'Selected local destinations',groupSnapshot);
      groupPropose.disabled=!capabilities?.operations.includes(groupSnapshot.writer==='binary-commit'?'file.group.propose-binary':'file.group.propose');
    }));
    field(f,'fileGroupDocument','Group text content',{type:'textarea'});
    field(f,'fileGroupAsset','Binary asset to publish',{type:'file'});
    field(f,'fileGroupReason','Reason for group publication');
    field(f,'fileGroupProposalId','Group proposal ID');
    const groupPropose=button(f,'file-group-propose','Propose to all selected destinations',()=>task('Creating one reviewed proposal for the selected destinations…',true,async call=>{
      if(!groupSnapshot||!inputs.fileGroupReason.value.trim())throw Error('Inspect the group and provide a reason first');
      const shared={expectedGroupRevision:groupSnapshot.groupRevision,expectedAuthorizationSha256:groupSnapshot.authorizationSha256,
        reason:inputs.fileGroupReason.value};
      if(groupSnapshot.writer==='binary-commit'){
        const file=inputs.fileGroupAsset.files?.[0];if(!file)throw Error('Choose one bounded binary asset');
        if(file.size>524288)throw Error('Binary asset exceeds the 512 KiB limit');
        const bytes=new Uint8Array(await file.arrayBuffer());let binary='';
        for(let offset=0;offset<bytes.length;offset+=0x8000)binary+=String.fromCharCode(...bytes.subarray(offset,offset+0x8000));
        shared.contentBase64=btoa(binary);
        groupRequestId=crypto.randomUUID();shared.requestId=groupRequestId;groupReconcile.disabled=false;
        groupProposal=await call('file.group.propose-binary',shared);
      }else{
        shared.documentWire=inputs.fileGroupDocument.value;
        groupRequestId=crypto.randomUUID();shared.requestId=groupRequestId;groupReconcile.disabled=false;
        groupProposal=await call('file.group.propose',shared);
      }
      inputs.fileGroupProposalId.value=groupProposal.id;display(groupView,'Group proposal awaiting independent review',groupProposal);
      groupProposalInspect.disabled=false;
    }));
    const groupReconcile=button(f,'file-group-reconcile','Inspect uncertain group proposal',()=>task('Reconciling the existing group request…',false,async call=>{
      if(!groupRequestId)throw Error('No uncertain group request is available');
      groupProposal=await call('file.group.proposal-inspect',{proposal:groupRequestId});
      inputs.fileGroupProposalId.value=groupProposal.id;display(groupView,'Reconciled group proposal',groupProposal);
      groupStatus.disabled=false;groupReview.disabled=!capabilities?.operations.includes('file.group.review')||groupProposal.stale!==false;
      groupProposalInspect.disabled=false;resolveFileObservation(groupProposal);
    }));
    const groupProposalInspect=button(f,'file-group-proposal-inspect','Inspect group proposal',()=>task('Inspecting the selected group proposal…',false,async call=>{
      const id=inputs.fileGroupProposalId.value.trim();if(!id)throw Error('Enter a group proposal ID first');
      groupProposal=await call('file.group.proposal-inspect',{proposal:id});display(groupView,'Group proposal',groupProposal);
      groupReview.disabled=!capabilities?.operations.includes('file.group.review')||groupProposal.stale!==false;
      groupStatus.disabled=!capabilities?.operations.includes('file.group.status');
    }));
    inputs.fileGroupProposalId.addEventListener('input',()=>{
      groupRequestId=inputs.fileGroupProposalId.value.trim()||null;groupProposal=null;
      groupProposalInspect.disabled=!capabilities?.operations.includes('file.group.proposal-inspect')||!groupRequestId;
      groupReview.disabled=true;groupStatus.disabled=true;
    });
    field(f,'fileGroupReviewReason','Independent group review reason');
    const groupReview=button(f,'file-group-review','Independently review group proposal',()=>task('Recording independent review of the exact group proposal…',true,async call=>{
      if(!groupProposal||!inputs.fileGroupReviewReason.value.trim())throw Error('Inspect the group proposal and provide a review reason');
      await call('file.group.review',{proposal:groupProposal.id,expectedProposalSha256:groupProposal.proposalSha256,reason:inputs.fileGroupReviewReason.value});
      groupProposal=await call('file.group.proposal-inspect',{proposal:groupProposal.id});display(groupView,'Reviewed group proposal',groupProposal);
      groupStatus.disabled=false;
    }));
    const groupStatus=button(f,'file-group-status','Reconcile destination publication status',()=>task('Checking each destination ref independently…',false,async call=>{
      if(!groupProposal)throw Error('Inspect a group proposal first');
      groupStatuses=await call('file.group.status',{proposal:groupProposal.id});
      if(groupStatuses.destinations.every(row=>row.state!=='outcome-unknown'))clearUncertainty('group',groupProposal.id);
      groupView.replaceChildren(node('h3','Independent destination status'));
      groupView.append(node('p','Proposal reason: '+(groupProposal.reason||'No reason recorded.')));
      groupView.append(node('p','Each destination is checked and published independently.'));
      for(const destination of groupStatuses.destinations){
        const row=node('section');row.dataset.destinationStatus=destination.state;row.dataset.destination=destination.id;
        row.setAttribute('aria-label',destination.id+' status');
        row.append(node('h4',destination.id));
        row.append(node('p','Status: '+destination.state));
        if(destination.reason)row.append(node('p','Reason: '+destination.reason));
        if(destination.state==='published')row.append(node('p','Published to the registered local review branch.'));
        else if(destination.state==='pending'&&groupProposal.reviewers?.some(reviewer=>reviewer!==groupProposal.author))row.append(node('p','Action available: publish this reviewed destination.'));
        else if(destination.state==='pending')row.append(node('p','Pending independent review; publication is not available yet.'));
        else if(destination.state==='outcome-unknown')row.append(node('p','Action available: reconcile the existing attempt before retrying.'));
        else row.append(node('p','No publication action is available until the refusal is resolved.'));
        if(destination.state==='pending'&&groupProposal.reviewers?.some(reviewer=>reviewer!==groupProposal.author)){
          const publish=button(row,'file-group-publish','Create local review branch for '+destination.id,()=>task('Publishing one reviewed destination with compare-and-swap…',true,async publishCall=>{
            const receipt=await publishCall('file.group.destination-publish',{proposal:groupProposal.id,
              expectedProposalSha256:groupProposal.proposalSha256,destination:destination.id});
            row.append(node('pre',JSON.stringify(receipt,null,2)));publish.disabled=true;
          }));publish.disabled=!capabilities?.operations.includes('file.group.destination-publish');
        }
        groupView.append(row);
      }
      groupView.append(node('p','Each destination is a separate local compare-and-swap. Reconcile after an interrupted response; there is no cross-repository atomicity.'));
    }));
    function clearKnowledge() {
      if(nativeOpen(proposal)){
        const value=proposal.proposal;
        pendingNative={proposalId:value.id,record:value.request.record,requestId:value.request.id,
          authority:inputs.authority.value,principal,binding:capabilities?.binding,arguments:{proposal:value.id}};
      }
      if(fileProposal&&fileProposal.published!==true)pendingFile={id:fileProposal.id,authority:inputs.authority.value};
      selectedRecord=capture=extraction=sourcePreview=proposal=publication=transfer=sourcePage=proposalPage=fileSource=fileProposal=fileHistory=recordPage=null;
      resetNativeData();nextRecords.disabled=true;
      for(const area of outputs)if(area!==nativeRecoveryView)area.replaceChildren();
      for(const name of ['title','text','evidence','reason','reviewReason','nativePatch','agentInstruction','relationAddTarget','relationRemoveTarget'])inputs[name].value='';
      for(const name of ['relationAddType','relationRemoveType'])inputs[name].replaceChildren();inputs.confirmCommit.checked=false;
      resetFileRecord();
      if(inputs.fileDocument)inputs.fileDocument.value='';if(inputs.fileAsset)inputs.fileAsset.value='';
      if(inputs.fileDocument)inputs.fileDocument.parentElement.hidden=false;if(inputs.fileAsset)inputs.fileAsset.parentElement.hidden=true;
      if(inputs.fileReason)inputs.fileReason.value='';if(inputs.fileProposalId)inputs.fileProposalId.value=(uncertain?.kind==='file'&&(uncertain.proposal||uncertain.requestId))||fileAttempt?.id||pendingFile?.id||'';if(inputs.fileReviewReason)inputs.fileReviewReason.value='';
      if(inputs.fileGroupDocument)inputs.fileGroupDocument.value='';if(inputs.fileGroupAsset)inputs.fileGroupAsset.value='';
      if(inputs.fileGroupDocument)inputs.fileGroupDocument.parentElement.hidden=false;if(inputs.fileGroupAsset)inputs.fileGroupAsset.parentElement.hidden=true;
      if(inputs.fileGroupReason)inputs.fileGroupReason.value='';if(inputs.fileGroupProposalId)inputs.fileGroupProposalId.value=(uncertain?.kind==='group'&&(uncertain.proposal||uncertain.requestId))||groupRequestId||'';
      inputs.acknowledgeLosses.checked=false;
      for(const button of [captureButton,extractButton,useText,proposeButton,publishButton,commitButton,downloadTransfer,nextSources,nextProposals,
        fileHistoryButton,fileProposeButton,fileReconcile,fileProposalInspect,fileReview,filePublish,groupPropose,groupReconcile,
        groupProposalInspect,groupReview,groupStatus,...Object.values(decisions)])button.disabled=true;
      if(pendingFile)fileProposalInspect.disabled=!capabilities?.operations.includes('file.proposal-inspect');
      if(fileAttempt)fileReconcile.disabled=!capabilities?.operations.includes('file.proposal-inspect');
      if(groupRequestId){
        groupReconcile.disabled=!capabilities?.operations.includes('file.group.proposal-inspect');
        groupProposalInspect.disabled=!capabilities?.operations.includes('file.group.proposal-inspect');
      }
      renderNativePending();
    }
    function messageWithUncertainty(message){return uncertain?'An earlier operation may have completed. Inspect its state before retrying. '+message:message;}
    function interrupt(){
      if(controller&&activeWrite&&activeMutation)uncertain=activeMutation;
      ++sequence;if(controller)controller.abort();controller=null;activeWrite=false;activeMutation=null;renderNativePending();
    }
    function invalidate(message) {
      interrupt();clearKnowledge();host.removeAttribute('aria-busy');status.textContent=messageWithUncertainty(message);
    }
    async function post(request,signal,endpoint='/brain-operations/operate') {
      const response=await fetch(endpoint,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',signal,
        headers:{'content-type':'application/json'},body:JSON.stringify(request)});
      if(!response.ok||!response.body||!(response.headers.get('content-type')||'').toLowerCase().startsWith('application/json')){const error=Error('Operation unavailable');error.status=response.status;error.definitive=[400,401,403,405,413,415].includes(response.status);throw error;}
      const reader=response.body.getReader(),parts=[];let size=0;
      try{for(;;){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;if(size>ceiling)throw Error('Response too large');parts.push(part.value);}}
      catch(error){await reader.cancel().catch(()=>{});throw error;}finally{reader.releaseLock();}
      const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.length;}
      return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    }
    async function task(message,mayWrite,action) {
      if(controller&&activeWrite&&activeMutation)uncertain=activeMutation;
      const current=++sequence;if(controller)controller.abort();controller=new AbortController();activeWrite=false;activeMutation=null;const active=controller;let dispatched=false;const retainedBefore={fileAttempt,groupRequestId,nativeAttempt};
      const timer=setTimeout(()=>active.abort(),80000);host.setAttribute('aria-busy','true');status.textContent=messageWithUncertainty(message);
      function ensureCurrent(){if(current!==sequence||document.hidden||active.signal.aborted)throw Error('Selection changed');}
      async function call(operation,arguments_,version=null) {
        if(operation!=='authority.inspect'&&(!capabilities||!capabilities.operations.includes(operation)))throw Error('This action is unavailable for this connection');
        const request={format:version?'knowledge-operation-request/'+version:operation==='record.patch-propose'&&Object.hasOwn(arguments_,'patch')?'knowledge-operation-request/v9':operation.startsWith('file.')?'knowledge-operation-request/v6':['source.list','proposal.list','collection.semantic-inspect'].includes(operation)?'knowledge-operation-request/v3':operation.startsWith('transfer.')?'knowledge-operation-request/v2':'knowledge-operation-request/v1',authority:inputs.authority.value,operation,arguments:arguments_};
        const reads=new Set(['authority.inspect','record.get','record.history','collection.browse','collection.semantic-inspect','source.inspect','source.list','source.capture','source.extract','source.extraction-preview','proposal.inspect','proposal.list','proposal.reconcile','publication.preview','transfer.preview','transfer.download','file.inspect','file.history','file.proposal-inspect','file.group.inspect','file.group.proposal-inspect','file.group.status']);
        const writing=mayWrite&&!reads.has(operation);
        let mutation=null;
        if(writing){
          mutation={kind:operation.startsWith('file.group.')?'group':operation.startsWith('file.')?'file':['record.patch-propose','proposal.propose','proposal.review','proposal.dispose','proposal.commit'].includes(operation)?'native':'other',
            operation,arguments:JSON.parse(JSON.stringify(arguments_)),authority:inputs.authority.value,principal,binding:capabilities?.binding,
            record:arguments_.record||arguments_.request?.record,requestId:arguments_.requestId||arguments_.request?.id,proposal:arguments_.proposal};
          if(uncertain&&(uncertain.operation!==operation||!same(uncertain.arguments,mutation.arguments)))throw Error('Reconcile the original operation before another write');
          if(['record.patch-propose','proposal.propose'].includes(operation)){
            if(nativeAttempt&&nativeAttempt.requestId!==mutation.requestId)throw Error('Settle the original native request before proposing another change');
            nativeAttempt={...mutation,proposalId:nativeAttempt?.proposalId||null};
          }
          activeMutation=mutation;activeWrite=true;dispatched=true;renderNativePending();
        }
        const report=await post(request,active.signal),native=await validate(report,request);
        ensureCurrent();
        if(expectedOwner&&(report.contract!==expectedOwner.binding||report.authorization.principal!==expectedOwner.principal))throw Error('Selected owning writer changed');
        if(principal&&principal!==report.authorization.principal){principal=null;throw Error('Identity changed');}
        if(operation==='authority.inspect'){
          const advertised=report.hostCapabilities;
          if(advertised?.format!=='authoring-capabilities/v1'||advertised.authority!==request.authority||
            advertised.principal!==report.authorization.principal||advertised.binding!==report.contract||
            advertised.authorization!=='host-registration-only'||advertised.nativePolicy!=='required-per-operation'||
            advertised.executionAuthorized!==false||!Array.isArray(advertised.operations)||advertised.operations.length>64||
            advertised.operations.some(value=>typeof value!=='string'||value.length>100)||
            new Set(advertised.operations).size!==advertised.operations.length)throw Error('Action discovery unavailable');
          capabilities=advertised;
        }
        principal=report.authorization.principal;identity.textContent='Signed in as '+principal;
        if(writing){
          if(uncertain?.operation===operation&&same(uncertain.arguments,mutation.arguments))uncertain=null;
          if(nativeAttempt&&['record.patch-propose','proposal.propose'].includes(operation)&&typeof native?.proposal==='string'){
            nativeAttempt.proposalId=native.proposal;inputs.proposal.value=native.proposal;
            pendingNative={...nativeAttempt,arguments:{proposal:native.proposal}};
          }
          if(operation==='proposal.commit'){
            if(nativeAttempt?.proposalId===arguments_.proposal)nativeAttempt=null;
            if(pendingNative?.proposalId===arguments_.proposal)pendingNative=null;
          }
          if(['file.propose','file.propose-binary'].includes(operation)&&native?.id)pendingFile={id:native.id,authority:inputs.authority.value};
          if(operation==='file.publish'&&pendingFile?.id===arguments_.proposal)pendingFile=null;
          activeWrite=false;activeMutation=null;renderNativePending();
        }
        if(operation==='proposal.inspect')resolveNativeObservation(native);
        if(operation==='file.proposal-inspect')pendingFile=native.published===true?null:{id:native.id,authority:inputs.authority.value};
        if(operation==='file.proposal-inspect'||operation==='file.group.proposal-inspect')resolveFileObservation(native);
        if(operation==='proposal.reconcile'&&native?.inspection){
          const part=nativeObjectWires(report.nativeWire,{maxBytes:ceiling,maxNodes:65536,maxDepth:80}).inspection;
          if(!part||part==='null')throw Error('Recovered proposal wire is unavailable');
          wires.set(native.inspection,part);
        }
        if(native&&typeof native==='object')wires.set(native,report.nativeWire);return native;
      }
      try{await action(call,ensureCurrent,active.signal);if(current===sequence)status.textContent=messageWithUncertainty('Operation completed.');}
      catch(error){if(current===sequence){
        if(activeMutation&&!error.definitive)uncertain=activeMutation;
        if(!dispatched){fileAttempt=retainedBefore.fileAttempt;groupRequestId=retainedBefore.groupRequestId;nativeAttempt=retainedBefore.nativeAttempt;}
        if(activeMutation&&error.definitive&&!uncertain){
          if(nativeAttempt?.requestId===activeMutation.requestId)nativeAttempt=null;
          if(activeMutation.kind==='file'&&fileAttempt?.id===activeMutation.requestId)fileAttempt=null;
          if(activeMutation.kind==='group'&&groupRequestId===activeMutation.requestId)groupRequestId=null;
        }
        if(!mayWrite||dispatched)clearKnowledge();
        if(fileAttempt)fileReconcile.disabled=false;
        if(groupRequestId)groupReconcile.disabled=false;
        renderNativePending();
        if(nativeAttempt)show('review');
        status.textContent=mayWrite?
          (uncertain?'Operation not confirmed. It may have completed. Inspect the original request before retrying.':'Operation not confirmed. Inspect or correct the selection before continuing.'):
          messageWithUncertainty('Operation unavailable. Refresh the selection before continuing.');
      }}
      finally{clearTimeout(timer);if(current===sequence){host.removeAttribute('aria-busy');controller=null;activeWrite=false;activeMutation=null;syncCapabilities();}}

    }
    const connect=button(settings,'connect','Connect',()=>{
      if(pendingOwner()){inputs.authority.value=ownerAlias;status.textContent='Keep the current writer selected until pending work is settled.';renderNativePending();return;}
      ownerAlias=inputs.authority.value;
      invalidate('Connecting…');groupRequestId=null;groupProposal=null;groupSnapshot=null;description=null;principal=null;capabilities=null;agentAvailable=false;capabilityView.hidden=true;capabilityView.replaceChildren();
      task('Loading authority…',false,async (call,ensureCurrent,signal)=>{
        description=await discoverAuthority(call,{nativeData:true});
        if(capabilities?.operations.includes('collection.browse'))description=await call('authority.inspect',{},'v13');
        agentAvailable=false;
        try{
          const configReply=await fetch('/client.config.json',{credentials:'same-origin',cache:'no-store',redirect:'error',signal});
          if(configReply.ok){const config=await configReply.json();agentAvailable=config.features?.authoring===true&&config.features?.authoring_agent===true;}
        }catch{agentAvailable=false;}
        ensureCurrent();
        inputs.collection.replaceChildren();inputs.reviewCollection.replaceChildren();
        capabilityView.append(node('h2','Available actions'),node('p','These actions were offered when you connected. Permission is checked again for every record and operation.'));
        const actions=node('ul');capabilityView.append(actions);
        for(const [label,operations] of [['Collect source material',['source.inspect','source.capture','source.extraction-preview','source.extract']],
          ['Edit existing records',['record.get','record.patch-propose']],['Create records',['record.get','proposal.propose']],
          ['Review suggestions',['proposal.inspect','proposal.review']],['Apply reviewed changes',['proposal.inspect','proposal.commit']],
          ['Publish a selected view',['publication.preview','publication.deliver']],
          ['Edit registered sources',['file.inspect','file.propose']],
          ['Review registered file changes',['file.proposal-inspect','file.review']],
          ['Create local file review branches',['file.proposal-inspect','file.publish']],
          ['Propose to a registered destination group',['file.group.propose','file.group.destination-publish']],
          ['Propose opaque assets to a registered destination group',['file.group.propose-binary','file.group.destination-publish']]]){
          actions.append(node('li',label+': '+(operations.every(operation=>capabilities.operations.includes(operation))?'offered':'unavailable')));
        }
        capabilityView.append(node('p','Only exact paths and destinations registered by this host can be changed. Group destinations publish independently, so a partial result must be reconciled before continuing.'));
        capabilityView.hidden=false;
        for(const collection of description.collections){inputs.collection.append(new Option(collection.id+' · '+collection.kind,collection.id));inputs.reviewCollection.append(new Option(collection.id+' · '+collection.kind,collection.id));}
        for(const control of [inspectSource,loadRecord,loadHistory,loadProposal,previewPublication,previewTransfer,listSources,listProposals,loadVocabulary,inspectFile,listRecords])control.disabled=false;
        groupInspect.disabled=!capabilities?.operations.includes('file.group.inspect');
      });
    },{ready:true});
    inputs.authority.addEventListener('input',()=>{if(pendingOwner()){inputs.authority.value=ownerAlias;status.textContent='The original writer still owns pending work. Reconcile it before changing writers.';renderNativePending();return;}ownerAlias=inputs.authority.value;expectedOwner=null;fileAttempt=null;groupRequestId=null;groupProposal=null;groupSnapshot=null;invalidate('Authority changed. Connect again.');description=null;principal=null;capabilities=null;agentAvailable=false;capabilityView.hidden=true;capabilityView.replaceChildren();identity.textContent='';for(const control of [inspectSource,loadRecord,loadHistory,loadProposal,previewPublication,previewTransfer,listSources,listProposals,loadVocabulary,inspectFile,fileReconcile,groupInspect])control.disabled=true;syncCapabilities();});
    for(const name of ['source','record','collection','reviewCollection','proposal','consumer','transferPurpose','transferFormat'])inputs[name].addEventListener('input',()=>{
      interrupt();host.removeAttribute('aria-busy');
      if(name==='source'){capture=extraction=sourcePreview=null;sourceView.replaceChildren();for(const control of [captureButton,extractButton,useText])control.disabled=true;}
      else if(name==='record'||name==='collection'){
        if(name==='collection'){recordPage=null;browserView.replaceChildren();nextRecords.disabled=true;}
        selectedRecord=null;resetNativeData();inputs.nativePatch.value='';draftView.replaceChildren();for(const name of ['relationAddType','relationRemoveType'])inputs[name].replaceChildren();for(const name of ['relationAddTarget','relationRemoveTarget'])inputs[name].value='';recordView.replaceChildren();vocabularyView.replaceChildren();historyView.replaceChildren();proposeButton.disabled=true;
        if(!extraction||inputs.evidence.value!=='capture:'+extraction.captureSha256){inputs.title.value='';inputs.text.value='';inputs.evidence.value='';}
      }else if(name==='reviewCollection'){proposalPage=null;proposalList.replaceChildren();nextProposals.disabled=true;proposal=null;proposalView.replaceChildren();inputs.confirmCommit.checked=false;reviewAvailability();}
      else if(name==='proposal'){proposal=null;proposalView.replaceChildren();inputs.confirmCommit.checked=false;reviewAvailability();}
      else if(name==='consumer'){publication=null;publicationView.replaceChildren();publishButton.disabled=true;}
      else {transfer=null;transferView.replaceChildren();inputs.acknowledgeLosses.checked=false;downloadTransfer.disabled=true;}
      status.textContent=messageWithUncertainty('Selection changed. Inspect it before continuing.');
    });
    document.addEventListener('visibilitychange',()=>{if(document.hidden)invalidate('Preview cleared. Inspect the selection when you return.');});
    global.addEventListener('pagehide',()=>invalidate('Preview cleared.'));
    host.append(settings,status,identity,capabilityView,tabs,...Object.values(panels));
    syncCapabilities();
    return {clear:()=>invalidate('Preview cleared.'),connect:()=>connect.click(),
      suspendOwner(){
        if(pendingOwner())return false;
        invalidate('Owner selection changed. Connect to the current registered writer before continuing.');
        capabilities=null;principal=null;expectedOwner=null;syncCapabilities();return true;
      },
      selectAuthority(alias,binding,actor){
        if(typeof alias!=='string'||!alias.trim()||alias.length>2000||typeof binding!=='string'||!/^[a-f0-9]{64}$/.test(binding)||typeof actor!=='string'||!actor.trim()||actor.length>2000)throw Error('Invalid explicit writer hint');
        if(pendingOwner())return false;
        inputs.authority.value=alias;inputs.authority.dispatchEvent(new Event('input'));
        expectedOwner={binding,principal:actor};connect.click();return true;
      }};
  }
  global.KnowledgeOperations={mount,validate,discoverAuthority,nativeObjectWires,selectBrowsedRecord};
  if(typeof document!=='undefined')document.addEventListener('DOMContentLoaded',()=>{
    const hosts=document.querySelectorAll('[data-kb-knowledge-operations]');
    if(!hosts.length)return;
    Promise.resolve(global.KBShell?global.KBShell.mount({title:'Knowledge workbench'}):null)
      .then(()=>hosts.forEach(host=>mount(host)))
      .catch(()=>hosts.forEach(host=>{host.textContent='Knowledge workbench unavailable.';}));
  });
})(typeof window!=='undefined'?window:globalThis);
