package net.portswigger.mcp.tools

import burp.api.montoya.MontoyaApi
import burp.api.montoya.http.message.requests.HttpRequest
import burp.api.montoya.http.message.responses.HttpResponse

/**
 * Sends a batch of requests. With Burp's request engine (Montoya 2026.7+) they go in parallel under Burp's own
 * connection handling; on an older Burp, or if the engine fails, one after another as before. Results keep the order of
 * [requests]; a request without a response has a null response.
 */
internal object BatchSender {
    data class Result(val response: HttpResponse?, val millis: Long)

    fun send(api: MontoyaApi, requests: List<HttpRequest>, concurrency: Int = 5, cancelled: () -> Boolean = { false }): List<Result> {
        if (requests.size > 1) runCatching { return parallel(api, requests, concurrency, cancelled) }
            .onFailure { e -> if (e is InterruptedException) throw e }
        return requests.map { request ->
            if (cancelled()) return@map Result(null, 0)
            val started = System.nanoTime()
            val response = runCatching { api.http().sendRequest(request)?.response() }.getOrNull()
            Result(response, (System.nanoTime() - started) / 1_000_000)
        }
    }

    /** Burp's request engine. Any linkage error (an older Burp without it) falls back to [send]'s sequential path. */
    private fun parallel(api: MontoyaApi, requests: List<HttpRequest>, concurrency: Int, cancelled: () -> Boolean): List<Result> {
        val options = burp.api.montoya.http.execution.RequestEngineOptions.requestEngineOptions().withName("Spotter")
            .withResourcePool(burp.api.montoya.http.execution.ResourcePool.resourcePool().withConcurrentRequestLimit(concurrency.coerceIn(1, 20)))
        val engine = api.http().createRequestEngine(options)
        requests.forEachIndexed { i, request -> engine.queue(request, i.toString()) }
        val lifetime = engine.sendAll().lifetime()
        while (!lifetime.finished()) {
            if (cancelled()) { lifetime.cancel(); break }
            Thread.sleep(50)
        }
        val byLabel = lifetime.awaitCompletion().results().associateBy { it.label() }
        return requests.indices.map { i ->
            val r = byLabel[i.toString()]
            val response = r?.takeIf { it.status() == burp.api.montoya.http.execution.RequestStatus.RESPONDED }?.requestResponse()?.response()
            val millis = runCatching { r?.requestResponse()?.timingData()?.orElse(null)?.timeBetweenRequestSentAndEndOfResponse()?.toMillis() }.getOrNull() ?: 0L
            Result(response, millis)
        }
    }
}
