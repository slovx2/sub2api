<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '@/components/common/BaseDialog.vue'
import { getModelTraceHistory, testModelTrace, type ModelTraceTarget, type ModelTraceDetail, type ModelTraceHistoryEntry, type ProbeProtocol } from '@/api/admin/modeltrace'
import { extractApiErrorMessage } from '@/utils/apiError'

const props = defineProps<{ show: boolean; accountId: number; targets?: ModelTraceTarget[]; initialMethod?: ProbeProtocol }>()
const emit = defineEmits<{ close: [] }>()
const { t } = useI18n()
const protocol = ref<'' | ProbeProtocol>('')
const model = ref('')
const items = ref<ModelTraceHistoryEntry[]>([])
const cursor = ref<string>()
const busy = ref(false)
const failed = ref(false)
let requestGeneration = 0
let applied: { protocol?: ProbeProtocol; model?: string } = {}
const hasMore = computed(() => !!cursor.value)
const method = ref<ProbeProtocol>('text')
const testModels = computed(() => props.targets?.filter(t => t.protocol === method.value).map(t => t.model) ?? [])
const testModel = ref('')
function selectMethod(value: ProbeProtocol) {
  resetTest()
  method.value = value
  testModel.value = testModels.value[0] ?? ''
}
const testing = ref(false)
const testResult = ref<ModelTraceDetail>()
const testError = ref('')
let testRequest: AbortController | undefined

function resetTest() {
  testRequest?.abort()
  testRequest = undefined
  testing.value = false
  testResult.value = undefined
  testError.value = ''
}
onBeforeUnmount(resetTest)

async function testOnce() {
  if (testing.value || !testModel.value) return
  resetTest()
  const controller = new AbortController()
  testRequest = controller
  testing.value = true
  try {
    const result = await testModelTrace(props.accountId, method.value, testModel.value, controller.signal)
    if (!controller.signal.aborted) testResult.value = result
  } catch (error) {
    if (!controller.signal.aborted) testError.value = extractApiErrorMessage(error, t('modeltrace.testFailed'))
  } finally {
    if (testRequest === controller) {
      testRequest = undefined
      testing.value = false
    }
  }
}

async function load(more = false) {
  const generation = ++requestGeneration
  busy.value = true
  failed.value = false
  if (!more) {
    items.value = []; cursor.value = undefined
    applied = { protocol: protocol.value || undefined, model: model.value.trim() || undefined }
  }
  try {
    const page = await getModelTraceHistory({ account_id: props.accountId, ...applied, cursor: more ? cursor.value : undefined })
    if (generation !== requestGeneration) return
    items.value = more ? [...items.value, ...page.items] : page.items
    cursor.value = page.next_cursor
  } catch {
    if (generation === requestGeneration) failed.value = true
  } finally {
    if (generation === requestGeneration) busy.value = false
  }
}
watch(() => [props.show, props.accountId] as const, ([show]) => {
  selectMethod(props.initialMethod ?? 'text')
  if (show) { protocol.value = ''; model.value = ''; void load() }
  else { requestGeneration++; busy.value = false }
}, { immediate: true })
</script>

<template>
  <BaseDialog :show="show" :title="t('modeltrace.history')" width="wide" @close="emit('close')">
    <p class="mb-3 text-xs text-gray-500">{{ t('modeltrace.historyHint') }}</p>
    <form class="mb-4 flex flex-wrap gap-2" @submit.prevent="load()">
      <select v-model="protocol" class="input w-auto" :aria-label="t('modeltrace.protocol')">
        <option value="">{{ t('modeltrace.allProtocols') }}</option>
        <option value="codex">ModelTrace</option><option value="text">{{ t('modeltrace.protocolText') }}</option>
      </select>
      <input v-model="model" class="input max-w-xs" maxlength="256" :placeholder="t('modeltrace.request')" :aria-label="t('modeltrace.request')">
      <button type="submit" class="btn btn-secondary" :disabled="busy">{{ t('modeltrace.filter') }}</button>
      <div v-if="targets?.length" class="ml-auto flex flex-wrap items-center gap-2">
        <select :value="method" class="input w-auto" :aria-label="t('modeltrace.method')" :disabled="testing"
          @change="selectMethod(($event.target as HTMLSelectElement).value as ProbeProtocol)">
          <option value="text">{{ t('modeltrace.protocolText') }}</option>
          <option value="codex">ModelTrace</option>
        </select>
        <select v-if="testModels.length > 1" v-model="testModel" class="input w-auto" :aria-label="t('modeltrace.testModel')" :disabled="testing" @change="resetTest">
          <option v-for="name in testModels" :key="name" :value="name">{{ name }}</option>
        </select>
        <button type="button" class="btn btn-primary" :title="t('modeltrace.manualHint')" :disabled="testing || !testModel" @click="testOnce">
          {{ t(testing ? 'modeltrace.testing' : 'modeltrace.manualTest') }}
        </button>
      </div>
    </form>
    <div v-if="testResult || testError" role="status" class="mb-4 rounded-lg border border-gray-200 bg-gray-50 p-3 text-sm dark:border-gray-700 dark:bg-gray-900/40">
      <div class="flex flex-wrap items-center gap-2 text-xs">
        <strong>{{ t('modeltrace.manualTest') }}</strong>
        <span class="text-gray-500 dark:text-gray-400">{{ testModel }}</span>
        <span v-if="testResult && (testResult.actual_reply != null || testResult.status === 'success')" :class="testResult.verdict === 'matched' ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'">
          {{ t(testResult.verdict === 'unknown' ? 'modeltrace.uncertain' : testResult.verdict === 'matched' ? 'modeltrace.matched' : 'modeltrace.mismatched') }}
        </span>
      </div>
      <div v-if="testResult?.actual_reply != null" class="mt-1 max-h-48 overflow-y-auto whitespace-pre-wrap [overflow-wrap:anywhere]">{{ testResult.actual_reply.trim() ? testResult.actual_reply : t('modeltrace.emptyReply') }}</div>
      <div v-else-if="testResult?.prediction" class="mt-1 break-all">
        {{ t('modeltrace.fingerprint') }}: {{ testResult.prediction }} · {{ (testResult.probability * 100).toFixed(1) }}%
        <span class="ml-2 text-gray-500 dark:text-gray-400">{{ t('modeltrace.historyExpected') }}: {{ testResult.expected_model }}</span>
      </div>
      <div v-else class="mt-1 text-red-600 dark:text-red-400">{{ testError || testResult?.error || t('modeltrace.testFailed') }}</div>
    </div>
    <div v-if="failed" role="alert" class="mb-3 text-sm text-red-600">
      {{ t('modeltrace.historyError') }}
      <button class="ml-2 underline" type="button" @click="load(items.length > 0)">{{ t('modeltrace.retry') }}</button>
    </div>
    <div class="overflow-x-auto">
      <table v-if="items.length" class="w-full text-left text-xs">
        <thead><tr class="border-b dark:border-gray-700">
          <th class="p-2">{{ t('modeltrace.time') }}</th><th class="p-2">{{ t('modeltrace.protocol') }}</th>
          <th class="p-2">{{ t('modeltrace.request') }}</th><th class="p-2">{{ t('modeltrace.historyExpected') }}</th><th class="p-2">{{ t('modeltrace.result') }}</th>
        </tr></thead>
        <tbody>
          <tr v-for="item in items" :key="item.id" class="border-b align-top dark:border-gray-700">
            <td class="whitespace-nowrap p-2">{{ new Date(item.finished_at).toLocaleString() }}</td>
            <td class="p-2">{{ item.protocol === 'bps' ? 'BPS' : item.protocol === 'text' ? t('modeltrace.protocolText') : item.protocol === 'image' ? t('modeltrace.protocolImage') : 'ModelTrace' }}</td>
            <td class="break-all p-2">{{ item.model }}</td><td class="break-all p-2">{{ item.expected_model }}</td>
            <td class="p-2" :class="item.verdict === 'matched' ? 'text-green-600' : item.status === 'pending' ? 'text-gray-500' : 'text-red-600'">
              <span v-if="item.recheck" class="mr-1 text-amber-600 dark:text-amber-400" :title="t('modeltrace.recheckHint')">{{ t('modeltrace.recheck') }} · </span>
              <template v-if="item.actual_reply != null">
                {{ t('modeltrace.mismatched') }}
                <div class="mt-1 max-h-48 min-w-40 max-w-sm overflow-y-auto whitespace-pre-wrap break-words text-gray-900 [overflow-wrap:anywhere] dark:text-gray-100"><span class="text-gray-500 dark:text-gray-400">{{ t('modeltrace.actualReply') }}: </span>{{ item.actual_reply.trim() ? item.actual_reply : t('modeltrace.emptyReply') }}</div>
              </template>
              <template v-else-if="item.status === 'success'">
                {{ t(`modeltrace.${item.verdict === 'unknown' ? 'uncertain' : item.verdict}`) }} · {{ item.prediction }} {{ (item.probability * 100).toFixed(1) }}%
              </template>
              <template v-else>{{ t('modeltrace.failed') }} · {{ item.error || '—' }}</template>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="!busy && !failed" class="py-6 text-center text-sm text-gray-500">{{ t('modeltrace.noHistory') }}</p>
    </div>
    <p v-if="busy" class="mt-3 text-sm text-gray-500" role="status">{{ t('modeltrace.loading') }}</p>
    <button v-if="hasMore && !failed" type="button" class="btn btn-secondary mt-4" :disabled="busy" @click="load(true)">{{ t('modeltrace.loadMore') }}</button>
  </BaseDialog>
</template>
