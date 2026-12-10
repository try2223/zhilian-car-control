package io.github.cheryvehiclesdk

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.SecureRandom

class Config(val values: JSONObject) {
    fun get(key: String): String = values.getString(key)
    companion object {
        fun bundled(context: Context): Config = context.assets.open("protocol_defaults.json").bufferedReader().use { Config(JSONObject(it.readText()).put("stsp",JSONObject(context.assets.open("stsp_defaults.json").bufferedReader().use { s->s.readText() }))) }
        fun fromJson(text: String): Config = Config(JSONObject(text))
    }
}
/** Contains credentials. Never log or store without platform secure storage. */
class Session(var phone: String = "", var deviceId: String = UUID.randomUUID().toString(), var app: JSONObject = JSONObject(), var sdk: JSONObject = JSONObject(), var authChannel: String? = null) {
    fun toJson(): String = JSONObject().put("version",1).put("phone",phone).put("device_id",deviceId).put("app",filtered(app,listOf("accessToken","refreshToken","expireAt","refreshExpireAt"))).put("sdk",filtered(sdk,listOf("sdk_token","sdk_token_expire","sdk_refresh_token","sdk_refresh_token_expire","userId","dtspUserId","stspUserId","appSecret"))).apply { if(authChannel!=null) put("auth_channel",authChannel) }.toString()
    private fun filtered(value: JSONObject,fields: List<String>): JSONObject { val out=JSONObject(); fields.forEach { if(value.has(it) && !value.isNull(it)) out.put(it,value.get(it)) }; return out }
    override fun toString(): String = "Session(<redacted>)"
    companion object {
        fun fromJson(text: String): Session { val v=JSONObject(text); return Session(v.optString("phone"),v.optString("device_id",UUID.randomUUID().toString()),v.optJSONObject("app") ?: JSONObject(),v.optJSONObject("sdk") ?: JSONObject(),if(v.isNull("auth_channel")) null else v.optString("auth_channel")) }
    }
}
data class CommandTicket(val vin: String, val seq: String, val action: String, val accepted: Boolean = true, val platform: Int = 0)
data class CommandResult(val status: String, val result: String = "", val reasons: JSONArray = JSONArray(), val message: String = "") {
    companion object {
        fun parse(body: Any?, ticket: CommandTicket): CommandResult {
            val content=(body as? JSONObject)?.optJSONObject("content") ?: return CommandResult("pending")
            val data=content.optJSONObject("data") ?: return CommandResult("pending")
            if(content.optString("serviceType")=="5A02" || data.optString("seq")!=ticket.seq || (content.optString("vin").isNotEmpty() && content.optString("vin")!=ticket.vin)) return CommandResult("pending")
            val result=data.optString("result")
            if(result in listOf("1","3","4","6")) return CommandResult("failed",result,data.optJSONArray("reason") ?: JSONArray())
            if(result=="5" || (result=="2" && data.optString("hasAsy")!="1")) return CommandResult("success",result)
            return CommandResult(if(result=="2") "intermediate" else "pending",result)
        }
    }
}
/** Messages intentionally exclude server payloads and credentials. */
class CheryException(val kind: String, val code: String = "", val ticket: CommandTicket? = null): Exception("Chery SDK: $kind${if(code.isEmpty()) "" else " ($code)"}")
object ProtocolCrypto {
    private val random=SecureRandom()
    fun aes(text: String, key: ByteArray, iv: ByteArray): ByteArray {
        require(key.size in listOf(16,24,32) && iv.size==16)
        val cipher=Cipher.getInstance("AES/CBC/PKCS5Padding")
        cipher.init(Cipher.ENCRYPT_MODE,SecretKeySpec(key,"AES"),IvParameterSpec(iv))
        return cipher.doFinal(text.toByteArray(Charsets.UTF_8))
    }
    fun appEncrypt(text: String, key: ByteArray, iv: ByteArray = ByteArray(16).also { random.nextBytes(it) }): String = Base64.getEncoder().encodeToString(iv+aes(text,key,iv)).replace('+','-')
    fun password(text: String, random: String, iv: String): String = Base64.getEncoder().encodeToString(aes("$text|$random",random.toByteArray(Charsets.UTF_8),iv.toByteArray(Charsets.UTF_8)))
    private fun scalar(v: Any?): String = when(v) { null,JSONObject.NULL -> "null"; is String -> v; else -> JSONArray().put(v).toString().let { it.substring(1,it.length-1) } }
    fun canonical(body: JSONObject): String = body.keys().asSequence().sorted().joinToString("") { key ->
        val v=body.get(key)
        val value=when(v) {
            is JSONObject -> canonical(v)
            is JSONArray -> { var out="";for(i in 0 until v.length()) { when(val item=v.get(i)) { is JSONObject -> { out+=canonical(item);out=out.removeSuffix("&") };is JSONArray -> throw IllegalArgumentException("Nested arrays are unsupported");else -> out+=scalar(item) } };out }
            else -> scalar(v)
        }
        "$key=$value&"
    }
    fun sign(body: JSONObject, secret: String, nonce: String, timestamp: String, brand: String="chery"): String {
        val mac=Mac.getInstance("HmacSHA256"); mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8),"HmacSHA256"))
        return Base64.getEncoder().encodeToString(mac.doFinal((canonical(body)+"secretKey=$secret&nonce=$nonce&timestamp=$timestamp&x-App-Id=$brand").toByteArray(Charsets.UTF_8))).uppercase(java.util.Locale.ROOT)
    }
}
