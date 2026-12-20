package vanguard.kubernetes

# Disallow privileged containers
deny contains msg if {
    input.kind in {"Pod", "Deployment", "DaemonSet", "StatefulSet"}
    containers := pod_spec_containers
    container := containers[_]
    container.securityContext.privileged == true
    msg := sprintf("VGD-K8S-001: Container '%s' in %s '%s' must not run privileged", [container.name, input.kind, input.metadata.name])
}

# Require runAsNonRoot
deny contains msg if {
    input.kind in {"Pod", "Deployment", "DaemonSet", "StatefulSet"}
    containers := pod_spec_containers
    container := containers[_]
    not container.securityContext.runAsNonRoot == true
    msg := sprintf("VGD-K8S-002: Container '%s' in %s '%s' must set securityContext.runAsNonRoot=true", [container.name, input.kind, input.metadata.name])
}

pod_spec_containers := input.spec.containers if {
    input.kind == "Pod"
}

pod_spec_containers := input.spec.template.spec.containers if {
    input.kind != "Pod"
}
