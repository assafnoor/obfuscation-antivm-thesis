tigress --Verbosity=1 --Seed=1 --Environment=x86_64:Linux:Gcc:15.2 \
    --Transform=InitEntropy --Functions=main --InitEntropyKinds=vars \
    --Transform=InitOpaque --Functions=main \
    --Transform=SoftwareMetrics --Functions=SECRET_1 \
        --SoftwareMetricsJsonFileName=metrics_s0.json \
        --SoftwareMetricsKind=raw,halstead,mccabe \
    --Transform=AddOpaque --Functions=SECRET_1 --AddOpaqueCount=2 \
        --AddOpaqueKinds=true --AddOpaqueMaxSize=1 \
    --Transform=SoftwareMetrics --Functions=SECRET_1 \
        --SoftwareMetricsJsonFileName=metrics_s1.json \
        --SoftwareMetricsKind=raw,halstead,mccabe \
    --Transform=Flatten --Functions=SECRET_1 --FlattenDispatch=switch \
        --FlattenConditionalKinds=branch --FlattenSplitBasicBlocks=false \
        --FlattenDumpBlocks=true \
    --Transform=SoftwareMetrics --Functions=SECRET_1 \
        --SoftwareMetricsJsonFileName=metrics_s2.json \
        --SoftwareMetricsKind=raw,halstead,mccabe --out=obfuscated.c \
        original.c
