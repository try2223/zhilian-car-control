package io.github.cheryvehiclesdk

import org.json.JSONObject
import org.json.JSONArray
import java.net.URL
import java.net.URLEncoder
import java.util.Base64
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

class HTTPResponse(val status: Int, val body: String, val headers: Map<String,String> = emptyMap())
fun interface HTTPTransport { fun request(method: String,url: String,headers: Map<String,String>,body: String?,timeoutMillis: Int): HTTPResponse }
/** No redirects, response caching or automatic application retries. */
class NativeHTTPTransport: HTTPTransport {
    override fun request(method: String,url: String,headers: Map<String,String>,body: String?,timeoutMillis: Int): HTTPResponse {
        val c=URL(url).openConnection() as HttpsURLConnection
        try {
            c.requestMethod=method; c.instanceFollowRedirects=false; c.useCaches=false; c.connectTimeout=timeoutMillis; c.readTimeout=timeoutMillis
            headers.forEach { (k,v)->c.setRequestProperty(k,v) }
            // Fixed-length streaming prevents HttpURLConnection from silently replaying a buffered POST.
            if(body!=null) { val bytes=body.toByteArray(Charsets.UTF_8); c.doOutput=true; c.setFixedLengthStreamingMode(bytes.size); c.outputStream.use { it.write(bytes) } }
            val code=c.responseCode
            val text=(if(code in 200..299) c.inputStream else c.errorStream)?.bufferedReader()?.use { it.readText() } ?: ""
            return HTTPResponse(code,text,c.headerFields.entries.filter { it.key!=null }.associate { it.key!! to it.value.joinToString(", ") })
        } catch(e: Exception) { throw CheryException("transport") } finally { c.disconnect() }
    }
}
/** Synchronous serialized API. Call on a worker thread (e.g. Dispatchers.IO), never the UI thread. */
class CheryClient(config: Config,private val transport: HTTPTransport=NativeHTTPTransport(),private val timeoutMillis: Int=20000,private val beforeSubmit: ((CommandTicket) -> Unit)?=null,private val loginChannel: CheryLoginChannel=CheryLoginChannel.APP) {
    private val config=Config.fromJson(config.values.toString())
    private var session=Session().also { it.authChannel=if(loginChannel==CheryLoginChannel.APP) null else loginChannel.wireValue }
    private var controlCredential=""
    private var lastSeq=0L
    private var stspClient: STSP?=null
    private fun stsp(path: String,vin: String,extra: JSONObject=JSONObject(),ticket: CommandTicket?=null): Any? {ensureSDK();val service=stspClient ?: STSP(config.values.optJSONObject("stsp") ?: throw CheryException("unsupported")).also {stspClient=it};return service.read(path,vin,session.sdk.optString("sdk_token"),session.sdk.optString("stspUserId"),session.deviceId,{url,h,b->http("POST",url,h,b)},extra,ticket)}
    private val key=Base64.getDecoder().decode(config.get("app_body_key_base64"))
    init { require(timeoutMillis>0 && key.size in listOf(16,24,32)); listOf("auth_base","bff_base","ntsp_base").forEach { val u=URL(config.get(it)); require(u.protocol=="https" && u.host.isNotEmpty() && u.query==null && u.ref==null) } }
    @Synchronized fun importSession(value: Session) { if((value.authChannel ?: "app")!=loginChannel.wireValue) throw CheryException("authentication"); session=Session.fromJson(value.toJson()); session.authChannel=if(loginChannel==CheryLoginChannel.APP) null else loginChannel.wireValue; controlCredential=""; stspClient=null }
    @Synchronized fun exportSession(): Session = Session.fromJson(session.toJson())
    @Synchronized fun clearSession() { session=Session(); controlCredential=""; stspClient=null }
    private fun expired(value: Any?): Boolean {
        val text=value?.toString() ?: return false
        var n=text.toDoubleOrNull()
        if(n==null) { for(pattern in listOf("yyyy-MM-dd'T'HH:mm:ss.SSSXXX","yyyy-MM-dd'T'HH:mm:ssXXX")) { try { n=java.text.SimpleDateFormat(pattern,java.util.Locale.ROOT).parse(text)!!.time/1000.0; break } catch(_: Exception) {} } }
        n ?: return false
        if(n>1e12) n/=1000
        return n<=System.currentTimeMillis()/1000.0+30
    }
    private fun http(method: String,url: String,headers: Map<String,String>,body: String?,timeout: Int=timeoutMillis): JSONObject {
        val r=transport.request(method,url,headers,body,timeout)
        if(URL(url).path=="/api/v1/uaa/oauth/refresh-token" && (r.status==400 || r.status in 200..299)) {
            val failure=try { JSONObject(r.body) } catch(_: Exception) { null }
            if(failure!=null && (r.status==400 || failure.optString("status")=="400")) {
                val expiredMessages=setOf("访问令牌查询失败","刷新令牌已失效","刷新令牌已过期","刷新令牌不存在")
                val expiredCodes=setOf("invalid_grant","invalid_token","refresh_token_expired","refresh_token_invalid")
                if(failure.optString("message").trim() in expiredMessages || failure.optString("error").lowercase() in expiredCodes) throw CheryException("authentication")
            }
        }
        if(r.status==401) throw CheryException("authentication")
        if(r.status !in 200..299) throw CheryException("http",r.status.toString())
        return try { JSONObject(r.body) } catch(_: Exception) { throw CheryException("protocol") }
    }
    private fun app(path: String,body: JSONObject?=null,auth: Boolean=true,authService: Boolean=false,method: String="POST",query: Map<String,String> = emptyMap(),retry: Boolean=false): Any? {
        if(auth) { if(session.app.optString("accessToken").isEmpty()) throw CheryException("authentication"); if(expired(session.app.opt("expireAt"))) refreshAppToken() }
        require(query.keys.none { it in listOf("access_token","terminal") })
        val params=linkedMapOf<String,String>(); if(auth) params["access_token"]=session.app.getString("accessToken"); params["terminal"]="3"; params.putAll(query)
        val encrypted=ProtocolCrypto.appEncrypt(params.entries.joinToString("&") { "${it.key}=${it.value}" },key)
        val url=config.get(if(authService) "auth_base" else "bff_base").trimEnd('/')+"/"+path.trimStart('/')+"?encryptParam="+URLEncoder.encode(encrypted,"UTF-8")
        val headers=mapOf("Accept" to "application/json, text/plain, */*","Content-Type" to "application/json; charset=UTF-8","Accept-Language" to "zh-CN,zh;q=0.9","agent" to "android","request-channel" to "app","appVersion" to config.get("app_version"),"appVersionCode" to config.get("app_version_code"),"encryptFlag" to "true")
        try {
            val value=http(method,url,headers,body?.let { ProtocolCrypto.appEncrypt(it.toString(),key) })
            if(value.optString("status")=="401") throw CheryException("authentication")
            if(value.optString("status")!="200") throw CheryException("business",value.optString("status"))
            return value.opt("data").takeUnless { it==JSONObject.NULL }
        } catch(e: CheryException) { if(e.kind=="authentication" && auth && retry) { refreshAppToken(); return app(path,body,auth,authService,method,query,false) }; throw e }
    }
    @Synchronized fun login(phone: String,password: String) {
        require(Regex("[0-9]{11}").matches(phone))
        val info=app("api/v1/common/secret",JSONObject().put("algorithm","aes").put("username",phone),false,true) as? JSONObject ?: throw CheryException("protocol")
        val encrypted=ProtocolCrypto.password(password,info.getString("random"),info.getString("iv"))
        val p=JSONObject().put("username",phone).put("password",encrypted).put("client_id","bigapp").put("source",20).put("deviceCode","Google").put("deviceType","android").put("deviceId",session.deviceId)
        val value=app("api/v1/uaa/mobile/token/secret/app",p,false,true) as? JSONObject ?: throw CheryException("protocol")
        if(value.optString("accessToken").isEmpty()) throw CheryException("protocol")
        session=Session(phone,session.deviceId,value);controlCredential=""
    }
    /** Send one SMS; forward a legitimate slider result. Never automatically retry. */
    fun sendSmsCodeWithSolver(phone:String,solver:CaptchaSolver):Any? {val t=solver.solve(phone);return sendSmsCode(phone,t.consume(phone))}
    fun sendSmsCodeWithSlider(phone:String,slider:SliderSession):Any? {val proof=slider.consume(phone);return sendSmsCode(phone,proof)}
    @Synchronized fun sendSmsCode(phone: String,slideVerifyParam: JSONObject?=null): Any? {
        require(Regex("[0-9]{11}").matches(phone))
        return app("api/v1/common/mobile/sms",JSONObject().put("mobile",phone).put("template","register_verification_code").put("slideVerifyParam",slideVerifyParam ?: JSONObject.NULL).put("version",config.get("app_version")),false,true)
    }
    @Synchronized fun loginSms(phone: String,code: String,deviceModel: String="Google") {
        require(Regex("[0-9]{11}").matches(phone) && (code.length>=4 && code.isNotBlank()) && deviceModel.isNotBlank())
        val p=JSONObject().put("mobile",phone).put("verificationCode",code).put("source",20).put("deviceModel",deviceModel).put("deviceType","android").put("deviceId",session.deviceId)
        val v=app("api/v1/uaa/mobile/mobile-code-login",p,false,true) as? JSONObject ?: throw CheryException("protocol")
        if(v.optString("accessToken").isEmpty()) throw CheryException("protocol")
        session=Session(phone,session.deviceId,v);controlCredential=""
    }
    private fun qqRequest(path: String,body: JSONObject,accountGet: Boolean=false): Any? {
        val headers=QQLoginProtocol.headers(path,body,session.deviceId).toMutableMap()
        if(accountGet){val token=session.app.opt("accessToken") as? String ?: throw CheryException("authentication");if(token.isBlank()||QQLoginProtocol.hasControl(token))throw CheryException("authentication");headers["Authorization2"]=token}
        val value=http(if(accountGet)"GET" else "POST",QQLoginProtocol.BASE+path,headers,if(accountGet)null else body.toString())
        if(value.optString("code")!="0") {
            val message=value.opt("msg").let {if(it is String) it else ""}
            throw QQLoginException(value.optString("code","missing"),message)
        }
        return value.opt("data").takeUnless {it==JSONObject.NULL}
    }
    /** QQ account records with vinCode. Shared accounts may return an empty list. */
    @Synchronized fun qqVehicles(): List<JSONObject> {
        val rows=qqRequest("/iapp/appUserCar/v2/myCarList",JSONObject(),true) as? org.json.JSONArray ?: throw CheryException("protocol")
        return (0 until rows.length()).map { i ->
            val row=rows.opt(i) as? JSONObject ?: throw CheryException("protocol")
            val vin=row.opt("vinCode") as? String ?: throw CheryException("protocol")
            if(!Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin))throw CheryException("protocol")
            row
        }
    }
    /** Return the challenge image for manual solving; this call does not send an SMS. */
    @Synchronized fun qqImageChallenge(phone: String): String {
        val data=qqRequest(QQLoginProtocol.IMAGE_PATH,QQLoginProtocol.imageBody(phone)) as? JSONObject ?: throw CheryException("protocol")
        val image=data.opt("imageBase64")
        if(image !is String || image.isEmpty()) throw CheryException("protocol")
        return image
    }
    /** Sends one SMS with the user's manually entered image answer. No retry. */
    @Synchronized fun sendQQSMS(phone: String,imageCode: String) {qqRequest(QQLoginProtocol.SMS_PATH,QQLoginProtocol.smsBody(phone,imageCode))}
    @Synchronized fun loginQQSMS(phone: String,code: String) {
        val data=qqRequest(QQLoginProtocol.LOGIN_PATH,QQLoginProtocol.loginBody(phone,code)) as? JSONObject ?: throw CheryException("protocol")
        val token=data.opt("token")
        if(token !is String || token.isEmpty() || QQLoginProtocol.hasControl(token)) throw CheryException("protocol")
        val app=JSONObject().put("accessToken",token)
        if(data.has("tokenExpireTime") && !data.isNull("tokenExpireTime")) app.put("expireAt",data.get("tokenExpireTime"))
        session=Session(phone,session.deviceId,app,JSONObject());controlCredential=""
    }
    @Synchronized fun refreshAppToken() {
        val refresh=session.app.optString("refreshToken"); if(refresh.isEmpty()) throw CheryException("authentication")
        val value=app("api/v1/uaa/oauth/refresh-token",JSONObject().put("client_id","bigapp").put("grant_type","refresh_token").put("refresh_token",refresh),false,true) as? JSONObject ?: throw CheryException("protocol")
        if(value.optString("accessToken").isEmpty()) throw CheryException("protocol")
        session.app.remove("expireAt"); value.keys().forEach { k->if(!value.isNull(k)) session.app.put(k,value.get(k)) }
    }
    @Synchronized fun vehicles(): List<JSONObject> {
        val a=app("web/chery/car-service/v2/car-manage/list",method="GET",query=mapOf("mergeAuthFlag" to "1"),retry=true) as? JSONArray ?: throw CheryException("protocol")
        return (0 until a.length()).map { a.optJSONObject(it) ?: throw CheryException("protocol") }
    }
    private fun vehicle(vin: String?): JSONObject {
        val cars=vehicles().filter { vin==null || it.optString("vin")==vin }; require(cars.size==1) { "Select exactly one bound vehicle" }
        val car=cars.single(); if(!Regex("[A-HJ-NPR-Z0-9]{17}").matches(car.optString("vin"))) throw CheryException("protocol")
        if(car.optString("platform") !in listOf("0","1","2")) throw CheryException("unsupported"); return car
    }
    @Synchronized fun refreshSDKToken() {
        if(session.phone.isEmpty()) throw CheryException("authentication")
        val v=app("web/chery/car-service/v2/car-appsdk/getTspSdkToken",JSONObject().put("phone",session.phone),retry=true) as? JSONObject ?: throw CheryException("protocol")
        if(v.optString("sdk_token").isEmpty() || v.optString("userId").isEmpty()) throw CheryException("protocol"); session.sdk=v
    }
    private fun ensureSDK() { if(session.sdk.optString("sdk_token").isEmpty() || expired(session.sdk.opt("sdk_token_expire"))) refreshSDKToken(); if(session.sdk.optString("userId").isEmpty()) throw CheryException("authentication") }
    private fun native(path: String,body: JSONObject,accepted: String="000000",timeout: Int=timeoutMillis): Any? {
        ensureSDK(); val stamp=System.currentTimeMillis().toString(); val nonce=UUID.randomUUID().toString().replace("-","")
        val h=mutableMapOf("Content-Type" to "application/json","userId" to session.sdk.get("userId").toString(),"Authorization" to session.sdk.getString("sdk_token"),"x-App-Id" to config.get("brand"),"x-App-Sys" to "Android","x-App-Sys-Version" to "33","x-Mobile-Model" to "Pixel 5","timestamp" to stamp,"nonce" to nonce,"sign" to ProtocolCrypto.sign(body,config.get("ntsp_app_secret"),nonce,stamp,config.get("brand")))
        if(controlCredential.isNotEmpty()) h["x-Rc-Pwd"]=controlCredential
        val v=http("POST",config.get("ntsp_base").trimEnd('/')+path,h,body.toString(),timeout)
        if(v.optString("code")!=accepted) throw CheryException("business",v.optString("code"))
        val b=v.opt("body"); return if(b is String) { if(b.isBlank()) null else try { org.json.JSONTokener(b).nextValue() } catch(_: Exception) { throw CheryException("protocol") } } else b.takeUnless { it==JSONObject.NULL }
    }
    private fun dtsp(path: String,body: JSONObject,timeout: Int=timeoutMillis,pendingReceipt: Boolean=false): Any? {
        ensureSDK();val user=session.sdk.optString("dtspUserId");if(user.isEmpty()) throw CheryException("authentication")
        val h=mapOf("Content-Type" to "application/json","userId" to user,"access_token" to session.sdk.getString("sdk_token"),"timestamp" to System.currentTimeMillis().toString(),"nonce" to UUID.randomUUID().toString().replace("-",""))
        val v=http("POST",DTSP.host+path,h,DTSP.envelope(body,UUID.randomUUID().toString().replace("-","")).toString(),timeout)
        if(pendingReceipt && v.optString("resultCode")=="1008") return null
        if(v.optString("resultCode")=="616") throw DTSPWakeupException()
        if(v.optString("resultCode")=="401") throw DTSPParameterException(v.opt("resultMessage") as? String ?: "")
        if(v.optString("resultCode")!="200") throw CheryException("business",v.optString("resultCode"))
        val d=v.opt("data");if(d==null || d==JSONObject.NULL) throw CheryException("protocol")
        return if(d is String) try { org.json.JSONTokener(d).nextValue() } catch(_: Exception) {throw CheryException("protocol")} else d
    }
    private fun tripRecord(kind: String,vin: String?): Any? {
        val car=vehicle(vin)
        if(car.optString("platform")!="1") throw CheryException("unsupported")
        val body=JSONObject().put("vin",car.getString("vin"))
        if(kind=="switchData") {
            ensureSDK();val user=session.sdk.optString("dtspUserId")
            if(user.isEmpty()) throw CheryException("authentication")
            body.put("userId",user)
        }
        return dtsp("/cheryAppData/vehicleTripRecord/"+kind,body)
    }
    @Synchronized fun tripRecordState(vin: String?=null): Any? = tripRecord("switchData",vin)
    @Synchronized fun lastTrip(vin: String?=null): Any? = tripRecord("lastTime",vin)
    @Synchronized fun lastTripDetail(vin: String?=null): Any? = tripRecord("lastTimeDetailed",vin)
    @Synchronized fun state(vin: String?=null): JSONObject {
        val car=vehicle(vin); if(car.optString("platform")=="2")return STSP.state(stsp("/app-vehicle/v2/appVehicle/queryVehStatusEV",car.getString("vin")),car.getString("vin")); val v=(if(car.optString("platform")=="1") dtsp("/cheryAppData/vehicleRealtimeData/getVehicleConditionData",JSONObject().put("vin",car.getString("vin"))) else native("/asd/v1/rt/data",JSONObject().put("vin",car.getString("vin")))) as? JSONObject ?: throw CheryException("protocol")
        if(v.optString("vin")!=car.getString("vin")) throw CheryException("protocol"); return v
    }
    @Synchronized fun permissions(vin: String?=null): Any? { val c=vehicle(vin); if(c.optString("platform")=="2")return stsp("/app-vehicle/v1/appVehicle/getVehFuns",c.getString("vin")); val a=JSONArray(); c.optString("autMethod").split(',').filter { it.isNotEmpty() }.forEach { a.put(it.toIntOrNull() ?: throw CheryException("protocol")) }; return if(c.optString("platform")=="1") dtsp("/cheryAppData/baseData/vehicle/permissionList",JSONObject().put("vin",c.getString("vin")).put("vehicleTypeId",c.get("vehicleTypeId")).put("appRoleTypeList",a)) else native("/asd/v1/baseData/vehicle/permissions",JSONObject().put("vin",c.getString("vin")).put("vehicleTypeId",c.get("vehicleTypeId")).put("authType",a)) }
    @Synchronized fun query(path: String,params: JSONObject=JSONObject(),vin: String?=null): Any? {
        require(path in Routes.read); val copy=JSONObject(params.toString()); val car=vehicle(vin); if(car.optString("platform")!="0") throw CheryException("unsupported"); require(!copy.has("vin") || copy.optString("vin")==car.getString("vin")); return native(path,copy.put("vin",car.getString("vin")))
    }
    /** Explicit-VIN read-only bridge; does not enumerate or rewrite vehicle platform metadata. */
    @Synchronized fun queryNtspVehicle(vin: String,path: String,params: JSONObject=JSONObject()): Any? {
        require(Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin))
        require(path in Routes.read)
        val copy=JSONObject(params.toString())
        require(!copy.has("vin") || copy.opt("vin")==vin)
        return native(path,copy.put("vin",vin))
    }
    @Synchronized fun readNtspState(vin: String): JSONObject {
        val value=queryNtspVehicle(vin,"/asd/v1/rt/data") as? JSONObject ?: throw CheryException("protocol")
        if(value.opt("vin")!=vin) throw CheryException("protocol")
        return value
    }
    private fun submit(action: String,path: String,params: JSONObject,vin: String?): CommandTicket {
        val car=vehicle(vin)
        if(car.optString("platform")=="2") {
            return submitSTSP(car.getString("vin"),action,STSP.control(action,params))
        }
        if(car.optString("platform")=="1") {
            val commandParams=JSONObject(params.toString())
            if(action=="air" && !commandParams.has("airType")) car.optString("airType").toIntOrNull()?.let {commandParams.put("airType",it.toString())}
            val mapped=DTSP.translate(action,commandParams);ensureSDK();if(session.sdk.optString("dtspUserId").isEmpty()) throw CheryException("authentication")
            val body=JSONObject().put("userId",session.sdk.getString("dtspUserId")).put("vin",car.getString("vin"));mapped.second.keys().forEach { body.put(it,mapped.second.get(it)) }
            val unknown=CommandTicket(car.getString("vin"),"",action,false,1)
            beforeSubmit?.invoke(unknown)
            try { val ack=dtsp(mapped.first,body,timeout=maxOf(timeoutMillis,60000)) as? JSONObject ?: throw CheryException("protocol");val seq=ack.opt("seq") as? String ?: throw CheryException("protocol");if(seq.isBlank()) throw CheryException("protocol");return unknown.copy(seq=seq,accepted=true) }
            catch(e: CheryException) {if(e.kind in listOf("business","authentication") || (e.kind=="http" && (e.code.toIntOrNull() ?: 500)<500)) throw e;throw CheryException("uncertain",ticket=unknown)}
            catch(e: DTSPWakeupException) {throw e}
            catch(e: DTSPParameterException) {throw e}
            catch(_: Exception) {throw CheryException("uncertain",ticket=unknown)}
        }
        return submitNtsp(action,path,params,car.getString("vin"))
    }
    private fun submitSTSP(vin: String,action: String,body: JSONObject): CommandTicket {
        val unknown=CommandTicket(vin,"",action,false,2)
        beforeSubmit?.invoke(unknown)
        val ack=stsp("/app-vehicle/v1/appVehicle/remoteControl",vin,body,unknown) as? JSONObject ?: throw CheryException("uncertain",ticket=unknown)
        return unknown.copy(seq=STSP.sendId(ack,unknown),accepted=true)
    }
    /** Experimental raw STSP command; requires platform 2 and real-vehicle verification. */
    fun submitSTSPFeature(vin:String,feature:String,params:JSONObject=JSONObject(),modelCode:String="KX65EV",pcode:String=""):CommandTicket = submitSTSPCommand(vin,STSPFeatures.command(feature,params),modelCode,pcode)
    @Synchronized fun submitSTSPCommand(vin: String,command: JSONObject,modelCode: String="KX65EV",pcode: String=""): CommandTicket {
        require(Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin));val body=STSP.rawBody(command,modelCode,pcode);val car=vehicle(vin)
        if(car.optString("platform")!="2")throw CheryException("unsupported")
        return submitSTSP(car.getString("vin"),"stsp_raw",body)
    }
    /** Explicit authorized QQ3 NTSP VIN; air_on uses 25 C for 5 minutes. */
    @Synchronized fun qqControl(vin: String,action: String): CommandTicket {
        require(Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin))
        val (path,params)=when(action) {
            "lock" -> "lockControl" to JSONObject().put("lockType","0")
            "unlock" -> "lockControl" to JSONObject().put("lockType","1")
            "window_open" -> "windowControl" to JSONObject().put("controlType","1")
            "window_close" -> "windowControl" to JSONObject().put("controlType","0")
            "window_vent" -> "windowControl" to JSONObject().put("controlType","2")
            "air_on" -> "airControl" to JSONObject().put("airType","0").put("airControlType","1").put("temperature","25").put("times","5")
            "air_off" -> "airControl" to JSONObject().put("airType","0").put("airControlType","0")
            else -> throw CheryException("unsupported")
        }
        return submitNtsp(action,"/asc/v1/vc/"+path,params,vin)
    }
    @Synchronized fun qqChargeSchedule(vin: String): Any? = queryNtspVehicle(vin,"/asd/v1/vehicle/charge")
    /** Replace with one recurring HH:mm plan; weekday protocol values 1..7. */
    @Synchronized fun setQQChargeSchedule(vin: String,start: String,end: String,weekdays: List<Int>,enabled: Boolean=true,planEnabled: Boolean=true): CommandTicket {
        require(Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin))
        fun minute(s: String): Int { require(Regex("(?:[01][0-9]|2[0-3]):[0-5][0-9]").matches(s));return s.substring(0,2).toInt()*60+s.substring(3).toInt() }
        val a=minute(start);val duration=(minute(end)-a+1440)%1440
        require(duration>0&&weekdays.isNotEmpty()&&weekdays.distinct().size==weekdays.size&&weekdays.all{it in 1..7})
        val plan=JSONObject().put("switchStatus",if(planEnabled)1 else 0).put("startTime",a).put("timeConsuming",duration).put("cycleData",org.json.JSONArray(weekdays))
        return submitNtsp("charge_appoint_control","/asc/v1/vc/chargeAppointControl",JSONObject().put("mainSwitch",if(enabled)1 else 0).put("chargeAppointPlans",org.json.JSONArray().put(plan)),vin)
    }
    /** Immediate charging start/stop; QQ3 live verification is pending. */
    @Synchronized fun controlQQCharging(vin: String,enabled: Boolean,allowUnverified: Boolean=false): CommandTicket {
        require(Regex("[A-HJ-NPR-Z0-9]{17}").matches(vin));if(!allowUnverified)throw CheryException("unsupported")
        return submitNtsp("charge_start_stop_control","/asc/v1/vc/chargeStartStopControl",JSONObject().put("controlType",if(enabled)"1" else "0"),vin)
    }
    private fun submitNtsp(action: String,path: String,params: JSONObject,vin: String): CommandTicket {
        ensureSDK(); lastSeq=maxOf(System.currentTimeMillis(),lastSeq+1)
        val ticket=CommandTicket(vin,vin+"-"+lastSeq,action)
        val body=JSONObject(params.toString()).put("vin",ticket.vin).put("seq",ticket.seq).put("clientType",1)
        beforeSubmit?.invoke(ticket.copy(accepted=false))
        try { native(path,body,"A00079") } catch(e: CheryException) {
            if(e.kind in listOf("business","authentication") || (e.kind=="http" && (e.code.toIntOrNull() ?: 500)<500)) throw e
            throw CheryException("uncertain",ticket=ticket.copy(accepted=false))
        } catch(_: Exception) { throw CheryException("uncertain",ticket=ticket.copy(accepted=false)) }
        return ticket
    }
    @Synchronized fun lock(vin: String?=null): CommandTicket = submit("lock","/asc/v1/vc/lockControl",JSONObject().put("lockType","0"),vin)
    @Synchronized fun unlock(vin: String?=null,allowUnverified: Boolean=false): CommandTicket { require(allowUnverified); return submit("unlock","/asc/v1/vc/lockControl",JSONObject().put("lockType","1"),vin) }
    @Synchronized fun startEngine(minutes: Int=15,vin: String?=null): CommandTicket { require(minutes>0); return submit("engine_start",Routes.controls.getValue("engine"),JSONObject().put("controlType","1").put("times",minutes),vin) }
    @Synchronized fun controlWindows(mode: String,vin: String?=null): CommandTicket { val value=mapOf("close" to "0","open" to "1","vent" to "2")[mode] ?: throw IllegalArgumentException("Invalid window mode"); return submit("window_$mode",Routes.controls.getValue("window"),JSONObject().put("controlType",value),vin) }
    fun stopEngine(vin: String?=null,allowUnverified: Boolean=false): CommandTicket = submitUnverified("engine",JSONObject().put("controlType","0").put("times",15),vin,allowUnverified)
    fun controlTailgate(mode: String,vin: String?=null,allowUnverified: Boolean=false): CommandTicket { require(mode in listOf("open","close")); return submitUnverified("tailgate",JSONObject().put("controlType",if(mode=="open") "1" else "0"),vin,allowUnverified) }
    @Synchronized fun setControlCredential(value: String) { require(!value.contains('\r') && !value.contains('\n')); controlCredential=value }
    val controls: ControlAPI get() = ControlAPI(this)
    @Synchronized fun submitUnverified(action: String,params: JSONObject,vin: String?=null,allowUnverified: Boolean=false): CommandTicket {
        require(allowUnverified && action in Routes.controls); val copy=ControlCatalog.prepare(action,params); validateControl(action,copy); return submit(action,Routes.controls.getValue(action),copy,vin)
    }
    @Synchronized fun commandResult(ticket: CommandTicket): CommandResult = receipt(ticket,timeoutMillis)
    private fun receipt(ticket: CommandTicket,timeout: Int): CommandResult {
        require(ticket.seq.isNotBlank())
        if(ticket.platform==2)return STSP.result(stsp("/app-vehicle/v1/appVehicle/remote/result",ticket.vin,JSONObject().put("sendId",ticket.seq)),ticket)
        val body=JSONObject().put("vin",ticket.vin).put("seq",ticket.seq)
        return when(ticket.platform) { 0 -> CommandResult.parse(native("/asd/v1/vehicle/control/result",body,timeout=timeout),ticket);1 -> DTSP.receipt(dtsp("/cheryAppControl/remoteResult/find",body,timeout,pendingReceipt=true),ticket);else -> throw CheryException("unsupported") }
    }
    @Synchronized fun waitForCommand(ticket: CommandTicket,timeoutMillis: Long=50000,intervalMillis: Long=3000): CommandResult {
        require(timeoutMillis>0 && intervalMillis>0); val start=System.nanoTime()
        while(true) { val remaining=timeoutMillis-(System.nanoTime()-start)/1000000; if(remaining<=0) throw CheryException("timeout",ticket=ticket)
            val r=receipt(ticket,minOf(this.timeoutMillis.toLong(),remaining).toInt().coerceAtLeast(1)); if(r.status in listOf("success","failed")) return r
            val rest=timeoutMillis-(System.nanoTime()-start)/1000000; if(rest<=0) throw CheryException("timeout",ticket=ticket); Thread.sleep(minOf(intervalMillis,rest))
        }
    }
    companion object {
        fun validateControl(action: String,p: JSONObject) {
            require(listOf("vin","seq","clientType").none { p.has(it) })
            if(action in listOf("engine","window","tailgate") && !(action=="window" && !p.has("controlType"))) require(p.opt("controlType") is String && p.optString("controlType") in (if(action=="window") listOf("0","1","2") else listOf("0","1","2")))
            val timed=(action=="engine" && p.optString("controlType")=="1") || (action=="air" && p.optString("airControlType")=="1") || (action=="front_windshield" && p.optString("frontWindshieldHeat")=="1") || (action=="seat" && p.has("times"))
            if(timed) { val t=p.opt("times"); if(action=="air") require(t is String && Regex("[0-9]+").matches(t) && (t.toLongOrNull() ?: 0)>0) else require(t is Number && t !is Float && t !is Double && t.toLong()>0) }
            if(action=="sunroof") require(p.opt("skylightType") is String && p.opt("controlType") is String)
        }
    }
}
