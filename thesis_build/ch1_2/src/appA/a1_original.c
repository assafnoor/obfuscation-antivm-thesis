void SECRET_1(unsigned long input[1] , unsigned long output[1] ) 
{ 
  unsigned long localStaticState[4] ;
  unsigned int _induction1_0_4 ;
  unsigned int _index0_25 ;

  {
  localStaticState[0UL] = input[0UL] + 790015903UL;
  localStaticState[1UL] = input[0UL] - 416007498UL;
  localStaticState[2UL] = input[0UL] + localStaticState[0UL];
  localStaticState[3UL] = (input[0UL] ^ 287693057UL) | 1626585122UL;
  _induction1_0_4 = 0UL;
  _index0_25 = 0UL;
  while (_index0_25 < 26UL) {
    if ((localStaticState[1UL] & 32UL) >> 5UL) {

    }
    _induction1_0_4 = (_induction1_0_4 + 1UL) % 4UL;
    _index0_25 += 2UL;
  }
  output[0UL] = (localStaticState[0UL] + localStaticState[1UL]) ^ localStaticState[2UL] * localStaticState[3UL];
}
}

int main(int argc , char *argv[] ) 
{ 
  unsigned long input[1] ;
  unsigned long output[1] ;
  int randomFuns_i5 ;
  unsigned long randomFuns_value6 ;
  int randomFuns_main_i7 ;

  {
  {
  {

  }
  }
  if (argc != 2) {
    printf("Call this program with %i arguments\n", 1);
    exit(-1);
  }
  randomFuns_i5 = 0;
  while (randomFuns_i5 < 1) {
    randomFuns_value6 = strtoul(argv[randomFuns_i5 + 1], 0, 10);
    input[randomFuns_i5] = randomFuns_value6;
    randomFuns_i5 ++;
  }
  SECRET_1(input, output);
  randomFuns_main_i7 = 0;
  while (randomFuns_main_i7 < 1) {
    printf("%lu\n", output[randomFuns_main_i7]);
    randomFuns_main_i7 ++;
  }
}
}
