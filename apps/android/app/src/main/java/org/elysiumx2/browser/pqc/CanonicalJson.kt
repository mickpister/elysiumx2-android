package org.elysiumx2.browser.pqc

import org.json.JSONArray
import org.json.JSONObject

object CanonicalJson {
    fun encode(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is JSONObject -> {
            val keys = value.keys().asSequence().toList().sorted()
            keys.joinToString(",", "{", "}") { key -> JSONObject.quote(key) + ":" + encode(value.get(key)) }
        }
        is JSONArray -> (0 until value.length()).joinToString(",", "[", "]") { encode(value.get(it)) }
        is Map<*, *> -> {
            val keys = value.keys.map { it.toString() }.sorted()
            keys.joinToString(",", "{", "}") { key -> JSONObject.quote(key) + ":" + encode(value[key]) }
        }
        is Number -> {
            val asLong = value.toLong()
            if (value.toDouble() == asLong.toDouble()) asLong.toString() else value.toString()
        }
        is Boolean -> value.toString()
        else -> JSONObject.quote(value.toString())
    }
}
