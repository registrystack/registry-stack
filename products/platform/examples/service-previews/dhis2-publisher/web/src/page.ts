import { createRegistryClient } from '../../generated/service.js'

const { births } = createRegistryClient()

function element(id: string): HTMLElement {
  const node = document.getElementById(id)
  if (!node) throw new Error('The page needs #' + id)
  return node
}

// The first page of release headers, as the publisher function reads them.
async function showReleases(rows: HTMLElement, status: HTMLElement) {
  try {
    const page = await births.statistics_births_list_releasesPage({ query: { limit: 50 } })
    for (const item of page.items) {
      const row = document.createElement('tr')
      for (const text of [item.period, String(item.version), item.status, item.withdrawal ? 'Yes' : 'No']) {
        const cell = document.createElement('td')
        cell.textContent = text
        row.append(cell)
      }
      rows.append(row)
    }
    status.textContent = page.items.length ? '' : 'No release has been published yet.'
  } catch {
    status.textContent = 'The releases could not be read.'
  }
}

void showReleases(element('releases'), element('releases-status'))
