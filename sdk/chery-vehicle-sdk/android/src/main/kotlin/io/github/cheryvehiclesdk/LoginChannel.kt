package io.github.cheryvehiclesdk

/** Login channel: official Chery app session, or the WeChat mini-program session. */
enum class CheryLoginChannel(val wireValue: String) { APP("app"), MINI_PROGRAM("mini_program") }
