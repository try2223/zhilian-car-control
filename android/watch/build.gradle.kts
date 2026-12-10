plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "io.github.cherycontrol"
    compileSdk = 35
    defaultConfig {
        applicationId = "io.github.cherycontrol.watch"
        minSdk = 26
        targetSdk = 35
        versionCode = 3
        versionName = "0.2.1"
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    sourceSets["main"].java.srcDir(layout.buildDirectory.dir("generated/shared"))
}
val syncShared by tasks.registering(Sync::class) {
    from("../app/src/main/java") {
        include("**/VehicleService.kt", "**/QQVehicleService.kt", "**/VehicleGateway.kt", "**/ZhiyunVehicleService.kt",
            "**/ConfiguredControl.kt", "**/VehicleData.kt", "**/VehiclePresentation.kt", "**/VehicleWindows.kt", "**/VehicleTelemetry.kt", "**/StatefulControl.kt", "**/WidgetToggle.kt", "**/VehicleLocation.kt", "**/VehicleExecution.kt", "**/SecureStore.kt", "**/CredentialStore.kt", "**/DiagnosticTransport.kt",
            "**/DiagnosticLog.kt", "**/LoginDiagnostics.kt", "**/AppUpdateProtocol.kt", "**/UpdateFeedback.kt", "**/SmsCooldown.kt", "**/SmsFailurePolicy.kt", "**/STSPFeatureOptions.kt", "**/CheryLoginSettings.kt")
    }
    into(layout.buildDirectory.dir("generated/shared"))
}
tasks.named("preBuild") { dependsOn(syncShared) }
dependencies { implementation(project(":chery-sdk")) }
