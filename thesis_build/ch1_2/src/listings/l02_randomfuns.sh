tigress \
    --Verbosity=1 \
    --Seed=9 \
    --Environment=x86_64:Linux:Gcc:15.2 \
    --Transform=RandomFuns \
    --RandomFunsName=SECRET \
    --RandomFunsFunctionCount=1 \
    --RandomFunsType=long \
    --RandomFunsInputSize=1 \
    --RandomFunsLocalStaticStateSize=4 \
    --RandomFunsGlobalStaticStateSize=0 \
    --RandomFunsLocalDynamicStateSize=0 \
    --RandomFunsGlobalDynamicStateSize=0 \
    --RandomFunsBoolSize=1 \
    --RandomFunsLoopSize=25 \
    --RandomFunsOutputSize=1 \
    '--RandomFunsControlStructures=(if (if (if (bb 2) (bb 2)) (if (bb 2) (bb 2))) (bb 2))' \
    --out=gen.c \
    empty.c
