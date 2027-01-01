(() => {
  const root = document.getElementById('journal')
  const field = id => root.querySelector('#journal-' + id)
  const buttons = Array.from(root.querySelectorAll('button[data-status]'))
  const query = field('query')
  const kind = field('kind')
  const normalize = text => text.toLowerCase().replace(/ё/g, 'е').replace(/\s+/g, ' ').trim()
  const groups = Array.from(root.querySelectorAll('[data-group]'), el => {
    const status = el.dataset.group
    const heading = el.querySelector('h4')
    const labels = Array.from(el.querySelectorAll('th'), th => th.textContent)
    const rows = Array.from(el.querySelectorAll('tbody tr'), row => {
      const cells = Array.from(row.cells, (cell, i) => {
        cell.dataset.label = labels[i]
        return Array.from(cell.childNodes, node => node.textContent).join(' ')
      })
      const links = Array.from(row.querySelectorAll('td:last-child a'), a => a.getAttribute('href'))
      const timestamp = row.querySelector('time')?.dateTime || ''
      return {
        row, kind: row.querySelector('small').textContent,
        text: normalize([status, timestamp, ...cells, ...links].join(' '))
      }
    })
    return { el, status, rows, heading }
  })
  const total = groups.reduce((sum, group) => sum + group.rows.length, 0)
  let selected = ''

  function apply() {
    const terms = normalize(query.value).split(' ').filter(Boolean)
    const counts = new Map()
    let found = 0
    let available = 0
    for (const { el, status, heading, rows } of groups) {
      const visible = !selected || selected === status
      let count = 0
      for (const item of rows) {
        const match = (!kind.value || item.kind === kind.value) &&
          terms.every(term => item.text.includes(term))
        item.row.hidden = !match
        if (match) count++
      }
      el.hidden = !visible || count === 0
      counts.set(status, count)
      heading.lastChild.textContent = ' · ' + count
      available += count
      if (visible) found += count
    }
    counts.set('', available)
    for (const button of buttons) {
      const status = button.dataset.status
      button.querySelector('b').textContent = String(counts.get(status))
      button.setAttribute('aria-pressed', String(selected === status))
    }
    const scope = ['Показано ' + found + ' из ' + total, selected, kind.value]
    if (query.value.trim()) scope.push('Запрос «' + query.value.trim() + '»')
    field('count').textContent = scope.filter(Boolean).join(' · ')
    field('empty').hidden = found > 0
  }

  function clear() {
    query.value = ''
    kind.value = ''
    selected = ''
    apply()
  }

  function follow() {
    const id = location.hash.slice(1)
    if (!id.startsWith('check-')) return
    const row = document.getElementById(id)
    if (!row || !root.contains(row)) return
    if (row.closest('[hidden]')) clear()
    row.scrollIntoView({ block: 'start' })
  }

  query.addEventListener('input', apply)
  kind.addEventListener('change', apply)
  buttons.forEach(button => button.addEventListener('click', () => {
    selected = button.dataset.status
    apply()
  }))
  field('reset').addEventListener('click', () => {
    clear()
    query.focus()
  })
  document.addEventListener('click', event => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey ||
        event.shiftKey || event.altKey) return
    const link = event.target.closest('a[href^="#check-"]')
    if (link && link.hash === location.hash) follow()
  })
  window.addEventListener('hashchange', follow)
  apply()
  field('controls').hidden = false
  follow()
})()
