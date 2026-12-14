package dev.warpscout.app

import libXray.LibXray
import org.json.JSONObject

/** Conversion only. Credentials and native error messages must never go to logs. */
object XrayLinks {
    private const val API_VERSION = 3

    /** One profile per request: libXray's converter also accepts subscription lists. */
    fun isVlessLink(text: String): Boolean {
        val raw = text.trim()
        return raw.isNotEmpty() && raw.none { it.isWhitespace() } && raw.startsWith("vless://", ignoreCase = true)
    }

    fun isRealityLink(text: String): Boolean {
        val raw = text.trim()
        if (!isVlessLink(raw)) return false
        val query = raw.substringBefore('#').substringAfter('?', "").replace("&amp;", "&")
        return query.split('&').any { item ->
            item.substringBefore('=').equals("security", ignoreCase = true) &&
                item.substringAfter('=', "").equals("reality", ignoreCase = true)
        }
    }

    /** Parsed Xray outbound; throws a generic error without disclosing the link or native error. */
    fun outbound(text: String): JSONObject {
        require(isVlessLink(text)) { "Нужна одна ссылка VLESS" }
        val clean = text.trim().replace("&amp;", "&")
        val normalized = "vless://" + clean.substringAfter("://")
        val payload = JSONObject().put("text", normalized)
        val request = JSONObject().put("apiVersion", API_VERSION)
            .put("method", "convertShareLinksToXrayJson").put("payload", payload)
        val response = try {
            JSONObject(LibXray.invoke(request.toString()))
        } catch (_: Throwable) {
            throw IllegalArgumentException("Не удалось проверить ссылку движком Xray")
        }
        if (!response.optBoolean("success", false)) throw IllegalArgumentException("Неверная или неподдерживаемая ссылка VLESS/REALITY")
        val arr = response.optJSONObject("data")?.optJSONArray("outbounds")
        if (arr == null || arr.length() != 1) throw IllegalArgumentException("Нужна одна ссылка VLESS/REALITY")
        return arr.optJSONObject(0) ?: throw IllegalArgumentException("Неверная ссылка VLESS/REALITY")
    }
}
