import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createI18n } from 'vue-i18n'
import zh from '@/i18n/locales/zh/modeltrace'
import ModelTraceBadge from '../ModelTraceBadge.vue'
import ModelTraceSettings from '../ModelTraceSettings.vue'
import ModelTraceHistory from '../ModelTraceHistory.vue'
import HelpTooltip from '@/components/common/HelpTooltip.vue'
import type { ModelTraceSummary } from '@/api/admin/modeltrace'

const api = vi.hoisted(() => ({ get: vi.fn(), save: vi.fn(), run: vi.fn(), test: vi.fn(), history: vi.fn(), success: vi.fn(), error: vi.fn() }))
vi.mock('@/api/admin/modeltrace', () => ({ getModelTraceSettings: api.get, saveModelTraceSettings: api.save, runModelTrace: api.run, testModelTrace: api.test, getModelTraceHistory: api.history }))
vi.mock('@/stores', () => ({ useAppStore: () => ({ showSuccess: api.success, showError: api.error }) }))
const i18n = () => createI18n({ legacy: false, locale: 'zh', messages: { zh: { modeltrace: Object.fromEntries(Object.entries(zh).map(([key, value]) => [key, (ctx: { named: (key: string) => unknown }) => value.replace(/\{(\w+)\}/g, (_, name: string) => String(ctx.named(name)))])) } } })
const summary = (): ModelTraceSummary => ({ enabled: true, running: false, auto_schedule: false, matched: 1, mismatched: 0, details: [
  { protocol: 'codex', model: 'requested', expected_model: 'actual', prediction: 'actual', probability: 0.60001, status: 'success', verdict: 'matched', finished_at: '2026-10-01T01:00:00Z', bank_version: 'bank', matched_since: null },
  { protocol: 'codex', model: 'requested2', expected_model: 'actual', prediction: 'other', probability: 0.6, status: 'success', verdict: 'unknown', finished_at: '2026-10-01T01:00:00Z', bank_version: 'bank', matched_since: null },
] })
afterEach(() => { vi.useRealTimers(); document.body.innerHTML = '' })
beforeEach(() => { vi.clearAllMocks(); api.history.mockResolvedValue({ items: [] }) })
describe('ModelTrace 摘要', () => {
  it('文字不匹配时提示框显示实际回复，历史区分空回复、旧记录和调用错误', async () => {
    const detail = {
      ...summary().details[0], protocol: 'text' as const, expected_model: '大狗叫',
      status: 'error' as const, verdict: 'mismatched' as const, error: '回复未包含「大狗叫」',
    }
    const reply = '叮咚！\n<b>小猫叫</b>'
    const value = { ...summary(), matched: 0, mismatched: 1, details: [{ ...detail, actual_reply: reply }] }
    api.history.mockResolvedValueOnce({ items: [
      { ...detail, id: 4, actual_reply: reply },
      { ...detail, id: 3, actual_reply: '' },
      { ...detail, id: 2 },
      { ...detail, id: 1, error: 'HTTP 503' },
    ] })
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: value }, attachTo: document.body, global: { plugins: [i18n()] } })
    await wrapper.get('button').trigger('focusin')
    const tooltip = document.querySelector('[role="tooltip"]')!
    expect(tooltip.textContent).toContain('实际回复: ' + reply)
    expect(tooltip.querySelector('b')).toBeNull()
    await wrapper.get('button').trigger('click')
    await flushPromises()
    const rows = document.querySelectorAll('[role="dialog"] tbody tr')
    expect(rows[0].textContent).toContain('实际回复: ' + reply)
    expect(rows[1].textContent).toContain('（空回复）')
    expect(rows[2].textContent).toContain(detail.error)
    expect(rows[2].textContent).not.toContain('实际回复')
    expect(rows[3].textContent).toContain('HTTP 503')
    expect(rows[3].textContent).not.toContain('实际回复')
    wrapper.unmount()
  })
  it('连续时长超过一天，每分钟本地更新；当前非匹配或停用时隐藏', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-10-03T02:05:00Z'))
    const value = summary()
    value.details[0].matched_since = '2026-10-01T00:00:00Z'
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: value }, attachTo: document.body, global: { plugins: [i18n()] } })
    await wrapper.get('button').trigger('focusin')
    const tooltip = () => document.querySelector('[role="tooltip"]')!.textContent
    expect(tooltip()).toContain('连续匹配 2 天 2 小时 5 分钟')
    await vi.advanceTimersByTimeAsync(60000)
    expect(tooltip()).toContain('连续匹配 2 天 2 小时 6 分钟')
    expect(api.history).not.toHaveBeenCalled()
    const failed = { ...value, details: value.details.map(d => ({ ...d, verdict: 'unknown' as const, status: 'error' as const })) }
    await wrapper.setProps({ summary: failed })
    expect(tooltip()).not.toContain('连续匹配')
    await wrapper.setProps({ summary: { ...value, enabled: false } })
    expect(tooltip()).not.toContain('连续匹配')
    await wrapper.setProps({ summary: { ...value, details: value.details.map(d => ({ ...d, matched_since: new Date().toISOString() })) } })
    expect(tooltip()).toContain('连续匹配不足 1 分钟')
    wrapper.unmount()
  })
  it('点击按需打开历史，关闭后焦点回到摘要按钮', async () => {
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: summary() }, attachTo: document.body, global: { plugins: [i18n()] } })
    const button = wrapper.get('button')
    ;(button.element as HTMLButtonElement).focus()
    expect(api.history).not.toHaveBeenCalled()
    await button.trigger('click'); await flushPromises()
    expect(document.querySelector('[role="dialog"]')).not.toBeNull()
    expect(api.history).toHaveBeenCalledWith(expect.objectContaining({ account_id: 42 }))
    expect(wrapper.emitted('historyOpen')?.[0]).toEqual([true])
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await flushPromises()
    expect(document.activeElement).toBe(button.element)
    expect(wrapper.emitted('historyOpen')?.at(-1)).toEqual([false])
    wrapper.unmount()
  })
  it('公共 tooltip 的按钮先聚焦再点击时保持打开', async () => {
    const wrapper = mount(HelpTooltip, { props: { trigger: 'click', content: '详情' }, slots: { trigger: '<button>查看</button>' }, attachTo: document.body })
    const button = wrapper.get('button')
    await button.trigger('focusin')
    await button.trigger('click')
    expect((document.querySelector('[role="tooltip"]') as HTMLElement).style.display).not.toBe('none')
    await button.trigger('click')
    expect((document.querySelector('[role="tooltip"]') as HTMLElement).style.display).toBe('none')
    wrapper.unmount()
  })
  it('自身处理悬浮、聚焦和失焦，悬浮移出后焦点仍保留详情', async () => {
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: summary() }, attachTo: document.body, global: { plugins: [i18n()] } })
    const button = wrapper.get('button')
    const tooltip = document.querySelector('[role="tooltip"]') as HTMLElement
    await button.trigger('mouseenter')
    expect(tooltip.style.display).not.toBe('none')
    await button.trigger('mouseleave')
    expect(tooltip.style.display).toBe('none')
    await button.trigger('focusin')
    await button.trigger('mouseleave')
    expect(tooltip.style.display).not.toBe('none')
    expect(button.attributes('aria-describedby')).toBe(tooltip.id)
    await button.trigger('focusout')
    expect(tooltip.style.display).toBe('none')
    wrapper.unmount()
  })
  it('仅外显匹配计数，键盘聚焦显示详情，60% 仍显示概率', async () => {
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: summary() }, attachTo: document.body, global: { plugins: [i18n()] } })
    const button = wrapper.get('button')
    expect(button.text()).toBe('匹配 1·不匹配 0')
    expect(button.text()).not.toContain('requested')
    await button.trigger('focusin')
    await flushPromises()
    const tooltip = document.querySelector('[role="tooltip"]')!
    expect((tooltip as HTMLElement).style.display).not.toBe('none')
    expect(tooltip.textContent).toContain('other 60.0%')
    expect(tooltip.textContent).not.toContain('60.001')
    await button.trigger('keydown', { key: 'Escape' })
    expect((tooltip as HTMLElement).style.display).toBe('none')
    wrapper.unmount()
  })
  it('是否显示概率跟随后端判定，不在前端重复阈值', async () => {
    const value = summary()
    value.details[0].probability = 0.5
    value.details[1] = { ...value.details[1], probability: 0.99, verdict: 'unknown' }
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: value }, attachTo: document.body, global: { plugins: [i18n()] } })
    await wrapper.get('button').trigger('focusin')
    const text = document.querySelector('[role="tooltip"]')!.textContent
    expect(text).not.toContain('50.0%')
    expect(text).toContain('other 99.0% · 无法确定')
    wrapper.unmount()
  })
  it('调度由探测接管时在详情中标识', async () => {
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: summary() }, attachTo: document.body, global: { plugins: [i18n()] } })
    await wrapper.get('button').trigger('focusin')
    const tooltip = () => document.querySelector('[role="tooltip"]')!.textContent
    expect(tooltip()).not.toContain('自动调度')
    await wrapper.setProps({ summary: { ...summary(), auto_schedule: true } })
    expect(tooltip()).toContain('自动调度')
    expect(wrapper.get('button').text()).toBe('匹配 1·不匹配 0')
    wrapper.unmount()
  })
  it('显示失败和停用，无法判定等同于不匹配标红展示', async () => {
    const value = summary(); value.enabled = false; value.matched = 0; value.mismatched = 1
    value.details[0].status = 'error'; value.details[0].error = 'HTTP 403'; value.details[0].verdict = 'mismatched'
    const wrapper = mount(ModelTraceBadge, { props: { accountId: 42, summary: value }, attachTo: document.body, global: { plugins: [i18n()] } })
    await wrapper.get('button').trigger('focusin')
    const tooltip = document.querySelector('[role="tooltip"]')!
    expect(tooltip.textContent).toContain('无法判定 · HTTP 403')
    expect(tooltip.textContent).toContain('已停用')
    expect(tooltip.innerHTML).toContain('text-red-300')
    expect(wrapper.get('button').text()).toBe('匹配 0·不匹配 1')
    wrapper.unmount()
  })
})

describe('ModelTrace 历史', () => {
  const entry = (id: number) => ({ ...summary().details[0], id })
  it('单独测试当前账号，展示完整回复，关闭后丢弃迟到的结果', async () => {
    api.history.mockResolvedValueOnce({ items: [entry(1)] })
    let finish!: (result: unknown) => void
    api.test.mockResolvedValueOnce({ verdict: 'matched', actual_reply: '大狗叫！汪汪。' })
      .mockResolvedValueOnce({ verdict: 'mismatched', actual_reply: '咯咯哒' })
      .mockResolvedValueOnce({ error: 'HTTP 503' })
      .mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    const wrapper = mount(ModelTraceHistory, { props: { show: true, accountId: 42, targets: [{protocol:'text',model:'gpt-6.3-astra',expected_model:''}] }, attachTo: document.body, global: { plugins: [i18n()] } })
    await flushPromises()
    const dialog = () => document.querySelector('[role="dialog"]')!
    const button = dialog().querySelector<HTMLButtonElement>('form button[type="button"]')!
    expect(button.textContent).toContain('手动测试')
    for (const expected of ['大狗叫！汪汪。', '咯咯哒', 'HTTP 503']) {
      button.click()
      await flushPromises()
      expect(dialog().querySelector('[role="status"]')!.textContent).toContain(expected)
      expect(dialog().querySelectorAll('tbody tr')).toHaveLength(1)
    }
    expect(api.test).toHaveBeenCalledWith(42, 'text', 'gpt-6.3-astra', expect.any(AbortSignal))
    expect(api.run).not.toHaveBeenCalled()
    expect(api.history).toHaveBeenCalledTimes(1)
    button.click()
    await flushPromises()
    expect(button.disabled).toBe(true)
    await wrapper.setProps({ show: false })
    expect(api.test.mock.calls[3][3].aborted).toBe(true)
    await wrapper.setProps({ show: true, accountId: 43 })
    finish({ actual_reply: '前一个账号' })
    await flushPromises()
    expect(dialog().textContent).not.toContain('前一个账号')
    wrapper.unmount()
  })
  it('游标分页保留已应用筛选，筛选变更后从第一页读取', async () => {
    api.history.mockResolvedValueOnce({ items: [entry(2)], next_cursor: 'next' }).mockResolvedValueOnce({ items: [entry(1)] }).mockResolvedValueOnce({ items: [] })
    const wrapper = mount(ModelTraceHistory, { props: { show: true, accountId: 42 }, attachTo: document.body, global: { plugins: [i18n()] } })
    await flushPromises()
    const dialog = () => document.querySelector('[role="dialog"]')!
    const input = dialog().querySelector('input')!
    input.value = 'changed'
    input.dispatchEvent(new Event('input', { bubbles: true }))
    await flushPromises()
    const more = Array.from(dialog().querySelectorAll('button')).find(b => b.textContent === '加载更多')!
    more.click(); await flushPromises()
    expect(api.history).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: 'next', model: undefined }))
    expect(dialog().querySelectorAll('tbody tr')).toHaveLength(2)
    dialog().querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    expect(api.history).toHaveBeenLastCalledWith(expect.objectContaining({ model: 'changed', cursor: undefined }))
    expect(dialog().textContent).toContain('最近 24 小时暂无探测记录')
    wrapper.unmount()
  })
  it('失败仅在弹窗提示，重试可恢复；关闭后忽略晚到响应', async () => {
    api.history.mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce({ items: [entry(1)] })
    const wrapper = mount(ModelTraceHistory, { props: { show: true, accountId: 42 }, attachTo: document.body, global: { plugins: [i18n()] } })
    await flushPromises()
    expect(document.querySelector('[role="alert"]')!.textContent).toContain('历史记录加载失败')
    ;(document.querySelector('[role="alert"] button') as HTMLButtonElement).click()
    await flushPromises()
    expect(document.querySelectorAll('tbody tr')).toHaveLength(1)
    let resolve!: (value: unknown) => void
    api.history.mockImplementationOnce(() => new Promise(r => { resolve = r }))
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
    await flushPromises()
    await wrapper.setProps({ show: false })
    resolve({ items: [entry(99)] }); await flushPromises()
    await wrapper.setProps({ show: true }); await flushPromises()
    expect(document.querySelectorAll('tbody tr')).toHaveLength(0)
    wrapper.unmount()
  })
})
describe('ModelTrace 设置', () => {
  it('删除首行保留后续输入框的 DOM 身份，编辑模型名不会替换输入框', async () => {
    api.get.mockResolvedValue({ config: { enabled: true, default_protocol: 'codex', account_protocols: {}, account_mode: 'all', account_ids: [], auto_schedule_account_ids: [], targets: [
      { protocol: 'codex', model: 'first', expected_model: '' },
      { protocol: 'codex', model: 'second', expected_model: '' },
    ], interval_minutes: 30, concurrency: 5 }, accounts: [], candidates: [] })
    const wrapper = mount(ModelTraceSettings, { global: { plugins: [i18n()] } })
    await flushPromises()
    const second = wrapper.findAll('input[maxlength="256"]')[2]
    const originalElement = second.element
    await second.setValue('edited')
    expect(wrapper.findAll('input[maxlength="256"]')[2].element).toBe(originalElement)
    await wrapper.findAll('button').find(b => b.text() === '移除')!.trigger('click')
    const remaining = wrapper.findAll('input[maxlength="256"]')[0]
    expect(remaining.element).toBe(originalElement)
    expect((remaining.element as HTMLInputElement).value).toBe('edited')
    wrapper.unmount()
  })
  it('保存全量选择和自填预期模型，脏配置禁止立即探测', async () => {
    api.get.mockResolvedValue({ config: { enabled: true, default_protocol: 'codex', account_protocols: {}, account_mode: 'all', account_ids: [], auto_schedule_account_ids: [], targets: [{ protocol: 'codex', model: 'requested', expected_model: '' }], interval_minutes: 30, concurrency: 5 }, accounts: [{ id: 1, name: 'test' }], candidates: ['actual'], bank_version: 'bank' })
    api.save.mockImplementation(async value => JSON.parse(JSON.stringify(value)))
    api.run.mockResolvedValue({ accepted: 1, running: 0, unavailable: 0 })
    const wrapper = mount(ModelTraceSettings, { global: { plugins: [i18n()] } })
    await flushPromises()
    const buttons = () => wrapper.findAll('button')
    const run = () => buttons().find(b => b.text() === '立即探测')!
    expect(run().attributes('disabled')).toBeUndefined()
    const modelInputs = wrapper.findAll('input[maxlength="256"]')
    await modelInputs[1].setValue('actual')
    expect(run().attributes('disabled')).toBeDefined()
    await buttons().find(b => b.text() === '保存探测设置')!.trigger('click')
    await flushPromises()
    expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ account_mode: 'all', targets: [{ protocol: 'codex', model: 'requested', expected_model: 'actual' }] }))
    expect(run().attributes('disabled')).toBeUndefined()
    await run().trigger('click'); await flushPromises()
    expect(api.run).toHaveBeenCalledTimes(1)
    wrapper.unmount()
  })
  it('自动调度可勾选未纳入探测的账号并提示暂不生效，全部账号模式下同样可选', async () => {
    api.get.mockResolvedValue({ config: { enabled: true, default_protocol: 'codex', account_protocols: {}, account_mode: 'selected', account_ids: [1], auto_schedule_account_ids: [], targets: [{ protocol: 'codex', model: 'requested', expected_model: '' }], interval_minutes: 30, concurrency: 5 }, accounts: [{ id: 1, name: 'probed' }, { id: 2, name: 'idle' }], candidates: ['requested'], bank_version: 'bank' })
    api.save.mockImplementation(async value => JSON.parse(JSON.stringify(value)))
    const wrapper = mount(ModelTraceSettings, { global: { plugins: [i18n()] } })
    await flushPromises()
    const block = () => wrapper.get('[data-testid="modeltrace-auto-schedule"]')
    const boxes = () => block().findAll('input[type="checkbox"]')
    expect(boxes()).toHaveLength(2)
    await boxes()[0].setValue(true)
    expect(block().text()).not.toContain('未纳入探测，暂不生效')
    await boxes()[1].setValue(true)
    expect(block().text().match(/未纳入探测，暂不生效/g)).toHaveLength(1)
    await wrapper.findAll('button').find(b => b.text() === '保存探测设置')!.trigger('click')
    await flushPromises()
    expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ account_ids: [1], auto_schedule_account_ids: [1, 2] }))
    // 切到全部账号后列表仍在，且都已纳入探测。
    await wrapper.get('input[type="radio"][value="all"]').setValue(true)
    expect(boxes()).toHaveLength(2)
    expect(block().text()).not.toContain('未纳入探测，暂不生效')
    await block().findAll('button').find(b => b.text() === '清空')!.trigger('click')
    expect(boxes().every(box => !(box.element as HTMLInputElement).checked)).toBe(true)
    wrapper.unmount()
  })
  it('加载配置时自动过滤已删除账号的历史残留 ID，可直接保存', async () => {
    api.get.mockResolvedValue({
      config: {
        enabled: true,
        default_protocol: 'codex', account_protocols: {}, account_mode: 'selected',
        account_ids: [8, 3, 7],
        auto_schedule_account_ids: [7, 3, 8],
        targets: [{ protocol: 'codex', model: 'gpt-6.1-sol', expected_model: 'gpt-6-astra' }],
        interval_minutes: 30,
        concurrency: 5,
      },
      accounts: [{ id: 3, name: 'cheyang' }, { id: 7, name: 'kewei1' }],
      candidates: ['gpt-6-astra'],
      bank_version: 'bank',
    })
    api.save.mockImplementation(async value => JSON.parse(JSON.stringify(value)))
    const wrapper = mount(ModelTraceSettings, { global: { plugins: [i18n()] } })
    await flushPromises()
    // 加载后过滤掉不可见的已删除账号 #8，不产生脏状态，且可直接保存。
    const runBtn = wrapper.findAll('button').find(b => b.text() === '立即探测')!
    expect(runBtn.attributes('disabled')).toBeUndefined()
    await wrapper.findAll('button').find(b => b.text() === '保存探测设置')!.trigger('click')
    await flushPromises()
    expect(api.save).toHaveBeenCalledWith(expect.objectContaining({ account_ids: [3, 7] }))
    wrapper.unmount()
  })
  it('桥接账号可单独选择指纹探测，其他账号继续使用默认文字方式', async () => {
    const targets = [
      { protocol: 'text', model: 'gpt-6.3-astra', expected_model: '' },
      { protocol: 'codex', model: 'gpt-6.3-astra', expected_model: 'gpt-6-astra' },
    ]
    api.get.mockResolvedValue({
      config: { enabled: true, default_protocol: 'text', account_protocols: {}, account_mode: 'selected', account_ids: [1, 2], auto_schedule_account_ids: [1], targets, interval_minutes: 30, concurrency: 5 },
      accounts: [{ id: 1, name: 'a', type: 'apikey' }, { id: 2, name: 'b', type: 'apikey' }],
      candidates: ['gpt-6-astra'],
    })
    api.save.mockImplementation(async value => JSON.parse(JSON.stringify(value)))
    const wrapper = mount(ModelTraceSettings, { global: { plugins: [i18n()] } })
    await flushPromises()
    expect(wrapper.text()).not.toContain('BPS')
    await wrapper.get('select[aria-label="a · 探测方式"]').setValue('codex')
    await wrapper.findAll('button').find(b => b.text() === '保存探测设置')!.trigger('click')
    await flushPromises()
    expect(api.save).toHaveBeenCalledWith(expect.objectContaining({
      default_protocol: 'text', account_protocols: { 1: 'codex' }, account_ids: [1, 2], targets,
    }))
    wrapper.unmount()
  })
  it('手动切换 ModelTrace 不改变定时设置，显示识别值和预期', async () => {
    api.test.mockResolvedValueOnce({ status: 'success', verdict: 'matched', prediction: 'gpt-6-astra', probability: .97, expected_model: 'gpt-6-astra' })
    const wrapper = mount(ModelTraceHistory, { props: { show: true, accountId: 42, targets: [
      { protocol: 'text', model: 'gpt-6.3-astra', expected_model: '' },
      { protocol: 'codex', model: 'gpt-6.3-astra', expected_model: 'gpt-6-astra' },
    ] }, attachTo: document.body, global: { plugins: [i18n()] } })
    await flushPromises()
    const dialog = document.querySelector('[role="dialog"]')!
    const select = dialog.querySelector<HTMLSelectElement>('select[aria-label="探测方式"]')!
    select.value = 'codex'
    select.dispatchEvent(new Event('change', { bubbles: true }))
    await flushPromises()
    dialog.querySelector<HTMLButtonElement>('form button[type="button"]')!.click()
    await flushPromises()
    expect(api.test).toHaveBeenCalledWith(42, 'codex', 'gpt-6.3-astra', expect.any(AbortSignal))
    expect(dialog.textContent).toContain('gpt-6-astra · 97.0%')
    expect(api.run).not.toHaveBeenCalled()
    expect(api.save).not.toHaveBeenCalled()
    wrapper.unmount()
  })
})
