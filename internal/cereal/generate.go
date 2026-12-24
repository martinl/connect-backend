package cereal

// Regenerate bindings after updating internal/cereal/schema/*.capnp:
//
//	CAPNP_STD="$(go list -m -f '{{.Dir}}' capnproto.org/go/capnp/v3)/std"
//	capnp compile \
//	  -I"${CAPNP_STD}" \
//	  -Ischema \
//	  -o"$(go env GOPATH)/bin/capnpc-go:." \
//	  --src-prefix=schema \
//	  schema/car.capnp schema/custom.capnp schema/legacy.capnp schema/log.capnp
//
//go:generate sh -c "capnp compile -I$(go list -m -f '{{.Dir}}' capnproto.org/go/capnp/v3)/std -Ischema -o$(go env GOPATH)/bin/capnpc-go:. --src-prefix=schema schema/car.capnp schema/custom.capnp schema/legacy.capnp schema/log.capnp"
