import { randomBytes } from 'node:crypto'
import { ids, testMapping, user } from '../functions/publish-dhis2/doubles.mjs'

const basic = (username, password) => 'Basic ' + Buffer.from(username + ':' + password).toString('base64')
const ref = id => ({ id })
const named = (id, name) => ({ id, name, shortName: name })
const units = [ids.north, ids.central, ids.south].map(ref)
const root = ref('OuCountry01')
const other = 'OtherData01'

export async function seed(origin) {
  // Only the empty, disposable database's factory login creates metadata.
  const admin = basic('admin', 'district')
  async function api(path, body, auth = admin, method = body === undefined ? 'GET' : 'POST') {
    const response = await fetch(origin + '/api/' + path, {
      method, redirect: 'error', signal: AbortSignal.timeout(30000),
      headers: { authorization: auth, accept: 'application/json', 'content-type': 'application/json' },
      body: JSON.stringify(body),
    })
    const data = await response.json()
    if (!response.ok || data.status === 'ERROR') {
      const codes = JSON.stringify(data).match(/E[0-9]{4}/gu) ?? []
      throw new Error('Fixture ' + method + ' ' + path.split('?')[0] + ' returned ' + response.status + ' ' + [...new Set(codes)].join(','))
    }
    return data
  }

  const info = await api('system/info?fields=version')
  const defaults = await api('categoryCombos?fields=id,name,categoryOptionCombos[id]&filter=name:eq:default')
  if (info.version !== '2.42.7.1') throw new Error('Unexpected DHIS2 patch')
  const [base] = defaults.categoryCombos
  const sex = ref('CategorySex')
  const combo = ref('SexCombo001')
  const options = ['OptFemale01', 'OptMale0001'].map(ref)
  const role = ref('BirthsRole1')
  const organisationUnits = [named(root.id, 'Country'), ...units.map(({ id }) => ({ ...named(id, id), parent: root }))]
    .map(unit => ({ ...unit, openingDate: '2000-01-01' }))
  const dataSet = {
    ...named(ids.dataSet, 'Monthly births'), periodType: 'Monthly', categoryCombo: ref(base.id),
    organisationUnits: units,
    dataSetElements: [ids.element, other].map(id => ({ dataElement: ref(id) })),
  }
  await api('metadata', {
    organisationUnits,
    userRoles: [{ ...named(role.id, 'Births importer'), authorities: ['F_DATAVALUE_ADD', 'F_DATAVALUE_DELETE', 'F_API_TOKEN_ADD'] }],
  })
  async function account(username) {
    const password = 'Test-5' + randomBytes(20).toString('hex')
    await api('users', {
      username, password, firstName: 'Synthetic', surname: username, userRoles: [role],
      organisationUnits: units, dataViewOrganisationUnits: units,
    })
    const auth = basic(username, password)
    const { id } = await api('me?fields=id', undefined, auth)
    return { auth, id }
  }
  const publisher = await account(user)
  const restricted = await account('restricted-importer')
  const clerk = await account('data-clerk')
  const share = (...accounts) => ({
    public: 'r-------', users: Object.fromEntries(accounts.map(({ id }) => [id, { id, access: 'r-rw----' }])),
  })
  const sharing = share(publisher, clerk)
  const categoryOptions = options.map(({ id }) => ({ ...named(id, id), sharing: share(publisher, clerk, restricted) }))
  await api('metadata', {
    categoryOptions,
    categories: [{ ...named(sex.id, 'Sex'), dataDimensionType: 'DISAGGREGATION', categoryOptions: options }],
    categoryCombos: [{ ...named(combo.id, 'Births by sex'), dataDimensionType: 'DISAGGREGATION', categories: [sex] }],
    categoryOptionCombos: [ids.female, ids.male].map((id, i) => ({ id, categoryCombo: combo, categoryOptions: [options[i]] })),
    dataElements: [ids.element, other, 'ExactBirth1'].map(id => ({
      ...named(id, id), domainType: 'AGGREGATE', valueType: 'INTEGER_ZERO_OR_POSITIVE',
      aggregationType: 'SUM', zeroIsSignificant: true, categoryCombo: combo,
    })),
  })
  dataSet.sharing = sharing
  await api('dataSets', dataSet)
  await api('dataSets', {
    ...dataSet, ...named(ids.exactDataSet, 'Restricted counts'), sharing: share(restricted, clerk),
    dataSetElements: [{ dataElement: ref('ExactBirth1') }],
  })
  async function tokenFor(account) {
    const { response } = await api('apiTokens', { expire: Date.now() + 3600000 }, account.auth)
    if (!response?.key) throw new Error('No fixture token')
    return response.key
  }
  const mapping = testMapping(mapping => mapping, origin)
  mapping.recipient.attributeOptionCombo = base.categoryOptionCombos[0].id
  return {
    token: await tokenFor(publisher), exactToken: await tokenFor(restricted), mapping, other,
    lock: () => api('dataSets/' + ids.dataSet, { ...dataSet, expiryDays: 1 }, admin, 'PUT'),
    restrict: limited => api('categoryOptions/' + options[0].id,
      { ...categoryOptions[0], sharing: limited ? share(clerk, restricted) : categoryOptions[0].sharing }, admin, 'PUT'),
    async edit(period, dataElement, orgUnit, categoryOptionCombo, value) {
      const result = await api('dataValueSets?importStrategy=CREATE_AND_UPDATE&async=false', {
        dataSet: ids.dataSet, dataValues: [{ period, dataElement, orgUnit, categoryOptionCombo,
          attributeOptionCombo: mapping.recipient.attributeOptionCombo, value }],
      }, clerk.auth)
      if (result.response?.status !== 'SUCCESS') throw new Error('Clerk write failed')
    },
    async read(period, dataSet = ids.dataSet) {
      const query = new URLSearchParams({ dataSet, period, includeDeleted: 'true' })
      for (const { id } of units) query.append('orgUnit', id)
      const result = await api('dataValueSets?' + query, undefined, clerk.auth)
      return result.dataValues
    },
  }
}
