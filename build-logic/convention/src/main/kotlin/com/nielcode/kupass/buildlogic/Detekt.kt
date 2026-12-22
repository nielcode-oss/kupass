package com.nielcode.kupass.buildlogic

import dev.detekt.gradle.Detekt
import dev.detekt.gradle.extensions.DetektExtension
import org.gradle.api.Project
import org.gradle.api.artifacts.VersionCatalogsExtension
import org.gradle.kotlin.dsl.configure
import org.gradle.kotlin.dsl.getByType
import org.gradle.kotlin.dsl.withType

/** Default rules plus config/detekt/detekt.yml and the Compose rules. No baseline: fix findings. */
internal fun Project.configureDetekt() {
    pluginManager.apply("dev.detekt")
    // Detekt's Kotlin analysis dependencies have their own classpaths, separate from the APK.
    configurations
        .matching { it.name in setOf("detekt", "detektPlugins") }
        .configureEach {
            resolutionStrategy.eachDependency {
                when ("${requested.group}:${requested.name}") {
                    "org.lz4:lz4-java" -> {
                        useTarget("at.yawk.lz4:lz4-java:1.11.4")
                        because(
                            "Use the maintained LZ4 fork; the old coordinates have no patched release"
                        )
                    }
                    "io.opentelemetry:opentelemetry-api",
                    "io.opentelemetry:opentelemetry-context" -> {
                        useVersion("1.67.0")
                        because(
                            "Keep the patched OpenTelemetry API and its context library aligned"
                        )
                    }
                }
            }
        }
    extensions.configure<DetektExtension> {
        config.setFrom(rootProject.file("config/detekt/detekt.yml"))
        buildUponDefaultConfig.set(true)
        parallel.set(true)
    }
    // A variant's detekt task reads that variant's KSP classes (Room) for type resolution, but
    // the plugin doesn't declare the dependency, so Gradle fails the build when both run.
    tasks.withType<Detekt>().configureEach {
        val kspTask = "ksp${name.removePrefix("detekt")}Kotlin"
        dependsOn(tasks.matching { it.name == kspTask })
    }
    val libs = extensions.getByType<VersionCatalogsExtension>().named("libs")
    dependencies.add("detektPlugins", libs.findLibrary("compose-rules-detekt").get())
}
