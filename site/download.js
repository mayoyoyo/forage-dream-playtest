'use strict'

// Only encrypted, individually authenticated pieces are hosted. The shared
// playtest password stays on this device, even when a download is retried.
const release = 'v' + document.documentElement.dataset.release
const dialog = document.createElement('dialog')
dialog.setAttribute('aria-labelledby','download-title')
dialog.innerHTML = `
  <form method="dialog">
    <h2 id="download-title"></h2>
    <label for="pass">Playtest password</label>
    <input type="password" id="pass" required autofocus autocomplete="off"
           spellcheck="false" autocapitalize="none" aria-describedby="download-status">
    <progress hidden max="100" aria-label="Download"></progress>
    <p id="download-status" role="status"></p>
    <footer>
      <button type="button" id="cancel">Cancel</button>
      <button type="submit" id="get">Download</button>
      <a hidden id="save">Save file</a>
    </footer>
    <button type="button" id="instructions"></button>
  </form>`
document.body.appendChild(dialog)
const pass = dialog.querySelector('#pass')
const cancel = dialog.querySelector('#cancel')
const statusLine = dialog.querySelector('#download-status')
const submit = dialog.querySelector('#get')
const save = dialog.querySelector('#save')
const meter = dialog.querySelector('progress')
const bytes = str => Uint8Array.from(atob(str), c => c.charCodeAt(0))
const encode = s => new TextEncoder().encode(s)
let job
let platform
const instructions = dialog.querySelector('#instructions')
const choices = [...document.querySelectorAll('.platforms button')]
let showGuide = false
function setGuide(os) {
  for (const choice of choices) {
    const panel = document.getElementById(choice.getAttribute('aria-controls'))
    const open = panel.id === 'setup-'+os
    panel.hidden = !open
    choice.setAttribute('aria-expanded', String(open))
  }
}
for (const choice of choices) {
  choice.addEventListener('click', () => {
    setGuide(choice.getAttribute('aria-expanded')==='true' ? null : choice.getAttribute('aria-controls').slice(6))
  })
}
instructions.onclick = () => {
  showGuide = true
  dialog.close()
}

function reset() {
  meter.hidden = save.hidden = true
  submit.hidden = pass.disabled = submit.disabled = false
  pass.value = ''
  instructions.hidden = false
  cancel.textContent = 'Cancel'
  statusLine.textContent = 'Your password stays in this browser.'
}

for (const button of document.querySelectorAll('button[data-platform]')) {
  button.addEventListener('click', () => {
    platform = button.dataset.platform
    setGuide(platform)
    instructions.textContent = platform === 'mac' ? 'Mac setup and Open Anyway' : 'Windows setup and updates'
    showGuide = false
    reset()
    dialog.querySelector('h2').textContent = platform === 'mac' ? 'Forage Dream for Mac' : 'Forage Dream for Windows'
    dialog.showModal()
  })
}

cancel.onclick = () => dialog.close()
dialog.onclose = () => {
  const reveal = showGuide || !save.hidden
  job?.abort()
  job = null
  reset()
  if (reveal) {
    document.querySelector('.platforms [aria-expanded="true"]').focus({preventScroll:true})
    document.getElementById('install').scrollIntoView({block:'start'})
  }
  if (save.hasAttribute('href')) {
    const last = save.href
    save.removeAttribute('href')
    setTimeout(() => URL.revokeObjectURL(last), 60000)
  }
}

async function request(url, signal) {
  const response = await fetch(url, {signal, credentials:'omit', mode:'same-origin'})
  if (!response.ok) throw Error('Unavailable')
  return response
}

async function unlock(info, secret, signal) {
  const material = await crypto.subtle.importKey('raw', encode(secret), 'PBKDF2', false, ['deriveKey'])
  const key = await crypto.subtle.deriveKey({
    name:'PBKDF2', salt:bytes(info.salt), iterations:info.rounds, hash:'SHA-256'
  }, material, {name:'AES-GCM', length:256}, false, ['decrypt'])
  const chunks = []
  let complete = 0
  async function readPiece(i) {
    const response = await request(release+'/'+info.parts[i], signal)
    const encrypted = await response.arrayBuffer()
    const iv = new Uint8Array(12)
    iv.set(bytes(info.prefix))
    new DataView(iv.buffer).setUint32(8,i)
    const additionalData = encode([info.file,info.size,info.sha256,i].join('/'))
    try {
      chunks[i] = await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData},key,encrypted)
    } catch {
      throw Error(i === 0 ? 'Password' : 'Damaged')
    }
    signal.throwIfAborted()
    complete += chunks[i].byteLength
    meter.value = Math.floor(complete*100/info.size)
    statusLine.textContent = 'Downloading · '+meter.value+'%'
  }
  await readPiece(0)
  meter.hidden = false
  let next = 1
  async function stream() {
    while (next < info.parts.length) await readPiece(next++)
  }
  await Promise.all([stream(),stream(),stream()])
  signal.throwIfAborted()
  const file = new Blob(chunks, {type:'application/octet-stream'})
  if (file.size !== info.size) throw Error('Incomplete')
  return file
}

dialog.querySelector('form').onsubmit = async event => {
  event.preventDefault()
  if (job || !pass.value || !save.hidden) return
  instructions.hidden = true
  const controller = new AbortController()
  job = controller
  const secret = pass.value
  pass.value = ''
  pass.disabled = submit.disabled = true
  cancel.focus()
  statusLine.textContent = 'Checking password…'
  try {
    const response = await request('downloads.json?build='+release,controller.signal)
    const info = (await response.json())[platform]
    const file = await unlock(info, secret, controller.signal)
    if (job !== controller) return
    save.href = URL.createObjectURL(file)
    save.download = info.file
    submit.hidden = true
    save.hidden = false
    cancel.textContent = 'Done'
    statusLine.textContent = 'Ready. If the download didn’t start, choose Save file.'
    save.click()
  } catch (error) {
    if (job !== controller) return
    controller.abort()
    reset()
    statusLine.textContent = !window.crypto?.subtle ? 'Please open this page over HTTPS in a current browser.'
      : error.message === 'Password' ? 'That password didn’t work. Please try again.'
      : 'The download was interrupted. Please try again.'
    pass.focus()
  } finally {
    if (job === controller) job = null
  }
}
