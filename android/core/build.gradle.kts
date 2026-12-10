// Plain Java, no Android dependencies: the protocol, crypto and download rules.
// Its tests run on any JDK: gradle :core:test (after tests/vectors/make_vectors.py).
plugins {
    `java-library`
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    testImplementation("junit:junit:4.13.2")
}

tasks.test {
    systemProperty("vectors", rootProject.file("tests/vectors/out").absolutePath)
    testLogging {
        showStandardStreams = true
        events("passed", "failed")
    }
}
